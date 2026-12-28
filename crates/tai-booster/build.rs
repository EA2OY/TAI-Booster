fn main() {
    slint_build::compile("ui/main.slint").expect("Failed to compile Slint UI");

    #[cfg(windows)]
    {
        let mut res = winres::WindowsResource::new();
        res.set_icon("../../assets/tai-soluciones.ico");
        res.set("ProductName", "TAI Booster");
        res.set(
            "FileDescription",
            "TAI Booster 3.1 Final Release - Suite Completa de Optimizacion, Limpieza Pro, Disco, Fotos y Media Pro, Software, Sistema y Drivers",
        );
        res.set("CompanyName", "Tai Soluciones");
        res.set("FileVersion", "3.1.0.0");
        res.set("ProductVersion", "3.1.0.0");
        res.set(
            "LegalCopyright",
            "Copyright (c) Tai Soluciones (taisoluciones@gmail.com)",
        );
        res.set_manifest(
            r#"
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity version="3.1.0.0" processorArchitecture="*" name="TaiSoluciones.TaiBooster" type="win32"/>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="requireAdministrator" uiAccess="false"/>
      </requestedPrivileges>
    </security>
  </trustInfo>
</assembly>
"#,
        );
        if let Err(e) = res.compile() {
            println!("cargo:warning=Could not embed Windows resources: {e}");
        }
    }
}
