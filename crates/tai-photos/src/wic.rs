//! Decodificador de imágenes nativo vía Windows Imaging Component (WIC — `IWICImagingFactory`):
//! - 0 dependencias C/ASM externas, 0 MB VRAM (CPU puro)
//! - Soporta nativamente JPG, PNG, BMP, GIF, TIFF, WebP y (si Windows tiene la extensión) HEIC/RAW
//! - Calcula **dHash de 64 bits** (`9×8` grayscale) y genera **miniaturas RGBA8** nítidas para la UI Slint.

use std::path::Path;

/// Hardware-accelerated (`POPCNT`) Hamming distance between two 64-bit perceptual hashes.
#[inline]
pub fn hamming_distance_64(a: u64, b: u64) -> u32 {
    (a ^ b).count_ones()
}

/// Computes a 64-bit difference hash (`dHash`: 9×8 grayscale, row[x] < row[x+1]) via Windows WIC.
#[cfg(windows)]
pub fn compute_dhash_64(path: &Path) -> Option<u64> {
    use windows::core::PCWSTR;
    use windows::Win32::Graphics::Imaging::{
        CLSID_WICImagingFactory, GUID_WICPixelFormat8bppGray, IWICImagingFactory,
        WICBitmapDitherTypeNone, WICBitmapInterpolationModeFant, WICBitmapPaletteTypeCustom,
        WICDecodeMetadataCacheOnDemand,
    };
    use windows::Win32::System::Com::{
        CoCreateInstance, CoInitializeEx, CoUninitialize, CLSCTX_INPROC_SERVER,
        COINIT_MULTITHREADED,
    };
    use windows::Win32::UI::Shell::SHCreateStreamOnFileEx;

    let clean = path.to_string_lossy().trim_start_matches(r"\\?\").to_string();
    let wide: Vec<u16> = clean.encode_utf16().chain(Some(0)).collect();

    unsafe {
        let hr = CoInitializeEx(None, COINIT_MULTITHREADED);
        let uninit = hr.is_ok();
        let res = (|| -> Option<u64> {
            let factory: IWICImagingFactory =
                CoCreateInstance(&CLSID_WICImagingFactory, None, CLSCTX_INPROC_SERVER).ok()?;
            // Use SHCreateStreamOnFileEx (STGM_READ | STGM_SHARE_DENY_NONE) so files are never locked
            let stream = SHCreateStreamOnFileEx(
                PCWSTR(wide.as_ptr()),
                0x0000_0040, // STGM_READ | STGM_SHARE_DENY_NONE
                0,
                false,
                None,
            )
            .ok()?;
            let decoder = factory
                .CreateDecoderFromStream(&stream, std::ptr::null(), WICDecodeMetadataCacheOnDemand)
                .ok()?;
            let frame = decoder.GetFrame(0).ok()?;

            let scaler = factory.CreateBitmapScaler().ok()?;
            scaler
                .Initialize(&frame, 9, 8, WICBitmapInterpolationModeFant)
                .ok()?;

            let conv = factory.CreateFormatConverter().ok()?;
            conv.Initialize(
                &scaler,
                &GUID_WICPixelFormat8bppGray,
                WICBitmapDitherTypeNone,
                None,
                0.0,
                WICBitmapPaletteTypeCustom,
            )
            .ok()?;

            let mut pixels = [0u8; 9 * 8];
            conv.CopyPixels(std::ptr::null(), 9, &mut pixels).ok()?;

            let mut hash = 0u64;
            let mut bit = 0u32;
            for y in 0..8 {
                let row = y * 9;
                for x in 0..8 {
                    if pixels[row + x] < pixels[row + x + 1] {
                        hash |= 1u64 << bit;
                    }
                    bit += 1;
                }
            }
            Some(hash)
        })();
        if uninit {
            CoUninitialize();
        }
        res
    }
}

/// Decodes and proportionally scales an image to `RGBA8` (`max_dim` px max side) for Slint side-by-side preview.
#[cfg(windows)]
pub fn render_thumbnail_rgba(path: &Path, max_dim: u32) -> Option<(u32, u32, Vec<u8>)> {
    use windows::core::PCWSTR;
    use windows::Win32::Graphics::Imaging::{
        CLSID_WICImagingFactory, GUID_WICPixelFormat32bppRGBA, IWICImagingFactory,
        WICBitmapDitherTypeNone, WICBitmapInterpolationModeFant, WICBitmapPaletteTypeCustom,
        WICDecodeMetadataCacheOnDemand,
    };
    use windows::Win32::System::Com::{
        CoCreateInstance, CoInitializeEx, CoUninitialize, CLSCTX_INPROC_SERVER,
        COINIT_MULTITHREADED,
    };
    use windows::Win32::UI::Shell::SHCreateStreamOnFileEx;

    let clean = path.to_string_lossy().trim_start_matches(r"\\?\").to_string();
    let wide: Vec<u16> = clean.encode_utf16().chain(Some(0)).collect();

    unsafe {
        let hr = CoInitializeEx(None, COINIT_MULTITHREADED);
        let uninit = hr.is_ok();
        let res = (|| -> Option<(u32, u32, Vec<u8>)> {
            let factory: IWICImagingFactory =
                CoCreateInstance(&CLSID_WICImagingFactory, None, CLSCTX_INPROC_SERVER).ok()?;
            let stream = SHCreateStreamOnFileEx(
                PCWSTR(wide.as_ptr()),
                0x0000_0040,
                0,
                false,
                None,
            )
            .ok()?;
            let decoder = factory
                .CreateDecoderFromStream(&stream, std::ptr::null(), WICDecodeMetadataCacheOnDemand)
                .ok()?;
            let frame = decoder.GetFrame(0).ok()?;

            let mut orig_w = 0u32;
            let mut orig_h = 0u32;
            frame.GetSize(&mut orig_w, &mut orig_h).ok()?;
            if orig_w == 0 || orig_h == 0 {
                return None;
            }
            let max_s = orig_w.max(orig_h);
            let scale = if max_s > max_dim {
                max_dim as f64 / max_s as f64
            } else {
                1.0
            };
            let dst_w = ((orig_w as f64 * scale).round() as u32).max(1);
            let dst_h = ((orig_h as f64 * scale).round() as u32).max(1);

            let scaler = factory.CreateBitmapScaler().ok()?;
            scaler
                .Initialize(&frame, dst_w, dst_h, WICBitmapInterpolationModeFant)
                .ok()?;

            let conv = factory.CreateFormatConverter().ok()?;
            conv.Initialize(
                &scaler,
                &GUID_WICPixelFormat32bppRGBA,
                WICBitmapDitherTypeNone,
                None,
                0.0,
                WICBitmapPaletteTypeCustom,
            )
            .ok()?;

            let stride = dst_w * 4;
            let mut rgba = vec![0u8; (stride * dst_h) as usize];
            conv.CopyPixels(std::ptr::null(), stride, &mut rgba).ok()?;
            Some((dst_w, dst_h, rgba))
        })();
        if uninit {
            CoUninitialize();
        }
        res
    }
}

#[cfg(not(windows))]
pub fn compute_dhash_64(_path: &Path) -> Option<u64> {
    None
}

#[cfg(not(windows))]
pub fn render_thumbnail_rgba(_path: &Path, _max_dim: u32) -> Option<(u32, u32, Vec<u8>)> {
    None
}
