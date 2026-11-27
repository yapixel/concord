/// Current Wi-Fi SSID detection for `WIFI-SSID` matching across Android, Linux, and Windows.
pub fn current_ssid() -> Option<String> {
    #[cfg(target_os = "android")]
    return android_ssid();
    #[cfg(target_os = "linux")]
    return linux_ssid();
    #[cfg(windows)]
    return windows_ssid();
    #[cfg(not(any(target_os = "android", target_os = "linux", windows)))]
    None
}

#[cfg(any(target_os = "android", test))]
pub(crate) fn parse_android_wifi_status(output: &str) -> Option<String> {
    for line in output.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Wifi is connected to ")
            && let Some(ssid) = unquote_ssid(rest)
        {
            return Some(ssid);
        }
        if let Some(rest) = trimmed.strip_prefix("WifiInfo:")
            && let Some(after) = rest.split("SSID:").nth(1)
        {
            let candidate = after.split(',').next().unwrap_or_default().trim();
            if let Some(ssid) = unquote_ssid(candidate) {
                return Some(ssid);
            }
        }
    }
    None
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_iw_link(output: &str) -> Option<String> {
    for line in output.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("SSID:") {
            let ssid = rest.trim();
            if !ssid.is_empty() && ssid != "<unknown ssid>" {
                return Some(ssid.to_string());
            }
        }
    }
    None
}

#[cfg(any(target_os = "android", test))]
fn unquote_ssid(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let unquoted = trimmed
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(trimmed);
    if unquoted.is_empty() || unquoted == "<unknown ssid>" || unquoted == "<none>" {
        return None;
    }
    Some(unquoted.to_string())
}

#[cfg(target_os = "android")]
fn android_ssid() -> Option<String> {
    let output = std::process::Command::new("cmd")
        .args(["wifi", "status"])
        .output()
        .ok()?;
    if output.status.success() {
        let text = String::from_utf8_lossy(&output.stdout);
        if let Some(ssid) = parse_android_wifi_status(&text) {
            return Some(ssid);
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn linux_ssid() -> Option<String> {
    if let Ok(output) = std::process::Command::new("iwgetid").arg("-r").output()
        && output.status.success()
    {
        let ssid = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if !ssid.is_empty() {
            return Some(ssid);
        }
    }
    if let Ok(entries) = std::fs::read_dir("/sys/class/net") {
        for entry in entries.flatten() {
            if !entry.path().join("wireless").exists() {
                continue;
            }
            let Some(iface) = entry.file_name().to_str().map(str::to_string) else {
                continue;
            };
            if let Ok(output) = std::process::Command::new("iw")
                .args(["dev", &iface, "link"])
                .output()
                && output.status.success()
                && let Some(ssid) = parse_iw_link(&String::from_utf8_lossy(&output.stdout))
            {
                return Some(ssid);
            }
        }
    }
    None
}

#[cfg(windows)]
fn windows_ssid() -> Option<String> {
    use windows_sys::Win32::Foundation::{ERROR_SUCCESS, HANDLE};
    use windows_sys::Win32::NetworkManagement::WiFi::{
        WLAN_CONNECTION_ATTRIBUTES, WLAN_INTERFACE_INFO_LIST, WlanCloseHandle, WlanEnumInterfaces,
        WlanFreeMemory, WlanOpenHandle, WlanQueryInterface, wlan_interface_state_connected,
        wlan_intf_opcode_current_connection,
    };

    let mut negotiated = 0u32;
    let mut handle: HANDLE = std::ptr::null_mut();
    // SAFETY: `negotiated` and `handle` are valid out-pointers for `WlanOpenHandle`.
    let rc = unsafe { WlanOpenHandle(2, std::ptr::null(), &mut negotiated, &mut handle) };
    if rc != ERROR_SUCCESS || handle.is_null() {
        return None;
    }
    struct HandleGuard(HANDLE);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            // SAFETY: `self.0` was opened by `WlanOpenHandle`.
            unsafe {
                let _ = WlanCloseHandle(self.0, std::ptr::null());
            }
        }
    }
    let _guard = HandleGuard(handle);

    let mut list_ptr: *mut WLAN_INTERFACE_INFO_LIST = std::ptr::null_mut();
    // SAFETY: `handle` is open and `list_ptr` receives a buffer freed by `WlanFreeMemory`.
    let rc = unsafe { WlanEnumInterfaces(handle, std::ptr::null(), &mut list_ptr) };
    if rc != ERROR_SUCCESS || list_ptr.is_null() {
        return None;
    }
    struct MemGuard<T>(*mut T);
    impl<T> Drop for MemGuard<T> {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: pointer came from `Wlan*` allocation APIs.
                unsafe { WlanFreeMemory(self.0.cast()) };
            }
        }
    }
    let _list_guard = MemGuard(list_ptr);

    // SAFETY: `list_ptr` points to a valid `WLAN_INTERFACE_INFO_LIST` with `dwNumberOfItems`.
    let list = unsafe { &*list_ptr };
    let count = usize::try_from(list.dwNumberOfItems).ok()?;
    // SAFETY: Windows allocates `dwNumberOfItems` contiguous `WLAN_INTERFACE_INFO` entries.
    let items = unsafe { std::slice::from_raw_parts(list.InterfaceInfo.as_ptr(), count) };
    for info in items {
        if info.isState != wlan_interface_state_connected {
            continue;
        }
        let mut data_size = 0u32;
        let mut data_ptr: *mut core::ffi::c_void = std::ptr::null_mut();
        // SAFETY: `handle` and `InterfaceGuid` are valid; `data_ptr` is freed via `MemGuard`.
        let rc = unsafe {
            WlanQueryInterface(
                handle,
                &info.InterfaceGuid,
                wlan_intf_opcode_current_connection,
                std::ptr::null(),
                &mut data_size,
                &mut data_ptr,
                std::ptr::null_mut(),
            )
        };
        if rc != ERROR_SUCCESS || data_ptr.is_null() {
            continue;
        }
        let _data_guard = MemGuard(data_ptr);
        if (data_size as usize) < std::mem::size_of::<WLAN_CONNECTION_ATTRIBUTES>() {
            continue;
        }
        // SAFETY: size checked against `WLAN_CONNECTION_ATTRIBUTES`.
        let attrs = unsafe { &*data_ptr.cast::<WLAN_CONNECTION_ATTRIBUTES>() };
        let ssid = &attrs.wlanAssociationAttributes.dot11Ssid;
        let len = usize::try_from(ssid.uSSIDLength)
            .unwrap_or(0)
            .min(ssid.ucSSID.len());
        if len > 0 {
            return Some(String::from_utf8_lossy(&ssid.ucSSID[..len]).into_owned());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_pixel_cmd_wifi_status() {
        let sample = "\
Wifi is enabled
==== ClientModeManager instance: ConcreteClientModeManager{id=1 iface=wlan1} ====
Wifi is connected to \"nanke\"
WifiInfo: SSID: \"nanke\", BSSID: 5a:b4:bb:22:a8:8e
";
        assert_eq!(parse_android_wifi_status(sample).as_deref(), Some("nanke"));
        assert_eq!(
            parse_android_wifi_status("WifiInfo: SSID: \"<unknown ssid>\", BSSID: 00"),
            None
        );
    }

    #[test]
    fn parses_linux_iw_link() {
        let sample = "\
Connected to 5a:b4:bb:22:a8:8e (on wlan0)
\tSSID: debiansid
\tfreq: 5180
";
        assert_eq!(parse_iw_link(sample).as_deref(), Some("debiansid"));
    }
}
