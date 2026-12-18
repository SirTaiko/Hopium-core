use super::{check, interface_luid};
use std::{
    ffi::OsString,
    io,
    net::IpAddr,
    os::windows::{ffi::OsStringExt, process::CommandExt},
    path::PathBuf,
    process::Command,
};
use tun_rs::AsyncDevice;
use windows_sys::Win32::{
    NetworkManagement::IpHelper::ConvertInterfaceLuidToGuid,
    System::{
        LibraryLoader::{GetModuleHandleW, GetProcAddress},
        SystemInformation::GetSystemDirectoryW,
        Threading::CREATE_NO_WINDOW,
    },
};

// DNS API is a system import already required by tun-rs. The no-argument
// BOOL-returning export is available on the supported Windows releases.
#[link(name = "dnsapi")]
unsafe extern "system" {
    fn DnsFlushResolverCache() -> i32;
}

pub(crate) fn flush_dns_cache() -> io::Result<()> {
    if unsafe { DnsFlushResolverCache() } != 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Helpers execute from the system directory and import Windows modules by
/// their system paths, regardless of the embedding application's environment.
pub(super) fn system_directory() -> io::Result<PathBuf> {
    let mut buffer = vec![0u16; 32768];
    let len = unsafe { GetSystemDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) } as usize;
    if len == 0 || len >= buffer.len() {
        return Err(io::Error::last_os_error());
    }
    Ok(PathBuf::from(OsString::from_wide(&buffer[..len])))
}

pub(super) fn powershell_command() -> io::Result<Command> {
    let system = system_directory()?;
    let home = system.join("WindowsPowerShell/v1.0");
    let mut cmd = Command::new(home.join("powershell.exe"));
    cmd.args(["-NoLogo", "-NoProfile", "-NonInteractive"])
        .creation_flags(CREATE_NO_WINDOW)
        .current_dir(&system)
        .env("PSModulePath", home.join("Modules"));
    Ok(cmd)
}

pub(super) fn adapter_guid(index: u32) -> io::Result<uuid::Uuid> {
    let luid = interface_luid(index)?;
    let mut guid = windows_sys::core::GUID::from_u128(0);
    check(unsafe { ConvertInterfaceLuidToGuid(&luid, &mut guid) })?;
    Ok(uuid::Uuid::from_fields(
        guid.data1,
        guid.data2,
        guid.data3,
        &guid.data4,
    ))
}

pub(crate) fn rename_interface(device: &AsyncDevice, name: &str) -> io::Result<()> {
    let index = device.if_index()?;
    // Select by index and verify the non-recycled interface identity before renaming.
    let output=powershell_command()?.args(["-Command",r#"
        $ErrorActionPreference='Stop'
        Import-Module (Join-Path $PSHOME 'Modules/NetAdapter/NetAdapter.psd1')
        $adapter=Get-NetAdapter -IncludeHidden -InterfaceIndex ([int]$env:HOPIUM_INTERNAL_INDEX)
        if ([guid]$adapter.InterfaceGuid -ne [guid]$env:HOPIUM_INTERNAL_GUID) {exit 1}
        if ($adapter.Name -ne $env:HOPIUM_INTERNAL_ALIAS) {
            Rename-NetAdapter -InputObject $adapter -NewName $env:HOPIUM_INTERNAL_ALIAS -Confirm:$false
        }
    "#]).env("HOPIUM_INTERNAL_INDEX",index.to_string()).env("HOPIUM_INTERNAL_GUID",adapter_guid(index)?.to_string())
    .env("HOPIUM_INTERNAL_ALIAS",name).output()?;
    if !output.status.success() || !device.name()?.eq_ignore_ascii_case(name) {
        return Err(io::Error::other(
            "cannot assign the requested alias to the new Wintun adapter",
        ));
    }
    Ok(())
}

pub(super) fn configure_dns(device: &AsyncDevice, servers: &[IpAddr]) -> io::Result<()> {
    // iphlpapi is already loaded by the statically imported IP Helper APIs.
    // On older releases tun-rs falls back to searching for netsh; use the
    // trusted system DnsClient module instead if the native API is absent.
    let lib = unsafe { GetModuleHandleW(windows_sys::w!("iphlpapi.dll")) };
    if !lib.is_null()
        && unsafe { GetProcAddress(lib, c"SetInterfaceDnsSettings".as_ptr().cast()) }.is_some()
    {
        let (v4, v6): (Vec<_>, Vec<_>) = servers.iter().copied().partition(IpAddr::is_ipv4);
        for family in [v4, v6] {
            if !family.is_empty() {
                device.set_dns_servers(&family)?;
            }
        }
        return Ok(());
    }
    let index = device.if_index()?;
    let values = servers
        .iter()
        .map(IpAddr::to_string)
        .collect::<Vec<_>>()
        .join(",");
    let output=powershell_command()?.args(["-Command",r#"
        $ErrorActionPreference='Stop'
        Import-Module (Join-Path $PSHOME 'Modules/NetAdapter/NetAdapter.psd1')
        Import-Module (Join-Path $PSHOME 'Modules/DnsClient/DnsClient.psd1')
        $i=[int]$env:HOPIUM_INTERNAL_INDEX
        if ([guid](Get-NetAdapter -IncludeHidden -InterfaceIndex $i).InterfaceGuid -ne [guid]$env:HOPIUM_INTERNAL_GUID) {exit 1}
        Set-DnsClientServerAddress -InterfaceIndex $i -ServerAddresses ($env:HOPIUM_INTERNAL_SERVERS -split ',')
    "#]).env("HOPIUM_INTERNAL_INDEX",index.to_string()).env("HOPIUM_INTERNAL_GUID",adapter_guid(index)?.to_string())
    .env("HOPIUM_INTERNAL_SERVERS",values).output()?;
    if !output.status.success() {
        return Err(io::Error::other("cannot set Wintun DNS servers"));
    }
    Ok(())
}
