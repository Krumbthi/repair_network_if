use slint::{ModelRc, StandardListViewItem, VecModel};
use std::cell::RefCell;
use std::ffi::OsString;
use std::os::windows::ffi::OsStringExt;
use std::ptr;
use std::rc::Rc;
use widestring::WideString;
use winapi::shared::minwindef::{DWORD, HLOCAL, ULONG};
use winapi::shared::ntdef::{LANG_NEUTRAL, LPWSTR, MAKELANGID, PWSTR, SUBLANG_DEFAULT};
use winapi::shared::winerror::ERROR_BUFFER_OVERFLOW;
use winapi::um::cfgmgr32::{CM_Disable_DevNode, CM_Enable_DevNode, CM_Locate_DevNodeW, DEVINST};
use winapi::um::errhandlingapi::GetLastError;
use winapi::um::handleapi::INVALID_HANDLE_VALUE;
use winapi::um::iphlpapi::GetAdaptersAddresses;
use winapi::um::iptypes::{
    IP_ADAPTER_ADDRESSES_LH, PIP_ADAPTER_ADDRESSES, GAA_FLAG_INCLUDE_PREFIX,
};
use winapi::um::setupapi::{
    SetupDiDestroyDeviceInfoList, SetupDiEnumDeviceInfo, SetupDiGetClassDevsW,
    SetupDiGetDeviceInstanceIdW, SetupDiGetDeviceRegistryPropertyW, DIGCF_PRESENT,
    SP_DEVINFO_DATA, SPDRP_DEVICEDESC,
};
use winapi::um::winbase::{
    FormatMessageW, LocalFree, FORMAT_MESSAGE_ALLOCATE_BUFFER, FORMAT_MESSAGE_FROM_SYSTEM,
    FORMAT_MESSAGE_IGNORE_INSERTS,
};
use winapi::DEFINE_GUID;

// Constants
const AF_UNSPEC: u32 = 0;
const IF_TYPE_IEEE80211: u32 = 71;
const IF_TYPE_ETHERNET: u32 = 6;
const NO_ERROR: u32 = 0;

DEFINE_GUID!(
    DEVCLASS_NET,
    0x4d36e972,
    0xe325,
    0x11ce,
    0xbf,
    0xc1,
    0x08,
    0x00,
    0x2b,
    0xe1,
    0x03,
    0x18
);

slint::include_modules!();

// Rename the Rust struct to avoid collision with Slint's NetworkAdapter
#[derive(Clone, Debug)]
struct AdapterInfo {
    name: String,
    device_id: String,
    adapter_type: String,
}

fn u16_to_string(ptr: PWSTR) -> Option<String> {
    if ptr.is_null() {
        return None;
    }

    unsafe {
        let len = (0..).take_while(|&i| *ptr.offset(i) != 0).count();
        let slice = std::slice::from_raw_parts(ptr, len);
        Some(OsString::from_wide(slice).to_string_lossy().into_owned())
    }
}

fn get_last_error_message(error_code: DWORD) -> String {
    unsafe {
        let mut buffer: LPWSTR = ptr::null_mut();
        let chars_written = FormatMessageW(
            FORMAT_MESSAGE_FROM_SYSTEM
                | FORMAT_MESSAGE_ALLOCATE_BUFFER
                | FORMAT_MESSAGE_IGNORE_INSERTS,
            ptr::null(),
            error_code,
            MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT) as DWORD,
            &mut buffer as *mut LPWSTR as LPWSTR,
            0,
            ptr::null_mut(),
        );
        if chars_written == 0 {
            return format!("Error code {} - no message available", error_code);
        }

        let message = WideString::from_ptr(buffer, chars_written as usize).to_string_lossy();
        LocalFree(buffer as HLOCAL);
        message
            .trim_end_matches('\r')
            .trim_end_matches('\n')
            .to_string()
    }
}

fn find_all_network_adapters() -> Result<Vec<AdapterInfo>, String> {
    unsafe {
        let mut out_buf_len: ULONG = 0;
        let mut adapters_addresses: Vec<u8> = Vec::new();

        // First call to get buffer size
        let mut ret_val = GetAdaptersAddresses(
            AF_UNSPEC as ULONG,
            GAA_FLAG_INCLUDE_PREFIX,
            ptr::null_mut(),
            ptr::null_mut(),
            &mut out_buf_len,
        );

        if ret_val == ERROR_BUFFER_OVERFLOW {
            adapters_addresses.resize(out_buf_len as usize, 0);
            ret_val = GetAdaptersAddresses(
                AF_UNSPEC as ULONG,
                GAA_FLAG_INCLUDE_PREFIX,
                ptr::null_mut(),
                adapters_addresses.as_mut_ptr() as PIP_ADAPTER_ADDRESSES,
                &mut out_buf_len,
            );
        }

        if ret_val != NO_ERROR {
            return Err(format!(
                "GetAdaptersAddresses failed: {} ({})",
                ret_val,
                get_last_error_message(ret_val)
            ));
        }

        let mut adapters = Vec::new();
        let mut current_adapter = adapters_addresses.as_mut_ptr() as PIP_ADAPTER_ADDRESSES;

        while !current_adapter.is_null() {
            let adapter = &*current_adapter;

            if let Some(description) = u16_to_string(adapter.Description) {
                let adapter_type = match adapter.IfType {
                    IF_TYPE_IEEE80211 => "Wi-Fi",
                    IF_TYPE_ETHERNET => "Ethernet",
                    _ => "Other",
                };

                // Find device instance ID using SetupAPI
                if let Ok(Some(device_id)) = find_device_id_for_adapter(&description) {
                    adapters.push(AdapterInfo {
                        name: description,
                        device_id,
                        adapter_type: adapter_type.to_string(),
                    });
                }
            }

            current_adapter = adapter.Next;
        }

        Ok(adapters)
    }
}

fn find_device_id_for_adapter(adapter_description: &str) -> Result<Option<String>, String> {
    unsafe {
        let h_dev_info = SetupDiGetClassDevsW(
            &DEVCLASS_NET,
            ptr::null_mut(),
            ptr::null_mut(),
            DIGCF_PRESENT,
        );

        if h_dev_info == INVALID_HANDLE_VALUE {
            return Err(format!(
                "SetupDiGetClassDevsW failed: {} ({})",
                GetLastError(),
                get_last_error_message(GetLastError())
            ));
        }

        let mut device_instance_id: Option<String> = None;
        let mut device_info_data: SP_DEVINFO_DATA = std::mem::zeroed();
        device_info_data.cbSize = std::mem::size_of::<SP_DEVINFO_DATA>() as DWORD;

        let mut device_index = 0;
        while SetupDiEnumDeviceInfo(h_dev_info, device_index, &mut device_info_data) != 0 {
            let mut desc_buf: Vec<u16> = vec![0; 256];
            let mut desc_required_size = 0;

            if SetupDiGetDeviceRegistryPropertyW(
                h_dev_info,
                &mut device_info_data,
                SPDRP_DEVICEDESC,
                ptr::null_mut(),
                desc_buf.as_mut_ptr() as *mut u8,
                (desc_buf.len() * std::mem::size_of::<u16>()) as DWORD,
                &mut desc_required_size,
            ) != 0
            {
                if let Some(device_desc) = u16_to_string(desc_buf.as_mut_ptr() as PWSTR) {
                    if device_desc == adapter_description {
                        let mut instance_id_buf: Vec<u16> = vec![0; 256];
                        let mut instance_id_required_size = 0;

                        if SetupDiGetDeviceInstanceIdW(
                            h_dev_info,
                            &mut device_info_data,
                            instance_id_buf.as_mut_ptr(),
                            instance_id_buf.len() as DWORD,
                            &mut instance_id_required_size,
                        ) != 0
                        {
                            if let Some(instance_id_str) =
                                u16_to_string(instance_id_buf.as_mut_ptr())
                            {
                                device_instance_id = Some(instance_id_str);
                                break;
                            }
                        }
                    }
                }
            }
            device_index += 1;
        }

        SetupDiDestroyDeviceInfoList(h_dev_info);
        Ok(device_instance_id)
    }
}

fn reload_driver_for_device(device_instance_id: &str) -> Result<(), String> {
    unsafe {
        let mut device_instance_id_wide: Vec<u16> = device_instance_id
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let device_instance_id_ptr = device_instance_id_wide.as_mut_ptr();
        let mut devinst: DEVINST = 0;

        let cm_locate_devnode_result =
            CM_Locate_DevNodeW(&mut devinst, device_instance_id_ptr, 0);
        if cm_locate_devnode_result != NO_ERROR {
            return Err(format!(
                "Failed to locate device node for ID '{}': error code {} ({})",
                device_instance_id,
                cm_locate_devnode_result,
                get_last_error_message(cm_locate_devnode_result)
            ));
        }

        let cm_disable_devnode_result = CM_Disable_DevNode(devinst, 0);
        if cm_disable_devnode_result != NO_ERROR {
            return Err(format!(
                "Failed to disable device node for ID '{}': error code {} ({})",
                device_instance_id,
                cm_disable_devnode_result,
                get_last_error_message(cm_disable_devnode_result)
            ));
        }

        let cm_enable_devnode_result = CM_Enable_DevNode(devinst, 0);
        if cm_enable_devnode_result != NO_ERROR {
            return Err(format!(
                "Failed to enable device node for ID '{}': error code {} ({})",
                device_instance_id,
                cm_enable_devnode_result,
                get_last_error_message(cm_enable_devnode_result)
            ));
        }
    }
    Ok(())
}

fn main() {
    let ui = AppWindow::new().unwrap();

    // Store adapters in a shared state
    let adapters: Rc<RefCell<Vec<AdapterInfo>>> = Rc::new(RefCell::new(Vec::new()));

    // Initial load of adapters
    {
        let ui_weak = ui.as_weak();
        let adapters_clone = adapters.clone();

        match find_all_network_adapters() {
            Ok(adapter_list) => {
                let model_items: Vec<StandardListViewItem> = adapter_list
                    .iter()
                    .map(|a| StandardListViewItem::from(format!("{} ({})", a.name, a.adapter_type).as_str()))
                    .collect();

                *adapters_clone.borrow_mut() = adapter_list;

                if let Some(ui) = ui_weak.upgrade() {
                    ui.set_adapter_list(ModelRc::new(VecModel::from(model_items)));
                    ui.set_status_message(format!(
                        "Found {} network adapter(s)",
                        adapters_clone.borrow().len()
                    ).into());
                }
            }
            Err(e) => {
                if let Some(ui) = ui_weak.upgrade() {
                    ui.set_status_message(format!("Error loading adapters: {}", e).into());
                }
            }
        }
    }

    // Handle refresh button
    {
        let ui_weak = ui.as_weak();
        let adapters_clone = adapters.clone();

        println!("Refreshing adapter list...");

        ui.on_refresh_adapters(move || {
            if let Some(ui) = ui_weak.upgrade() {
                ui.set_is_loading(true);
                ui.set_status_message("Refreshing adapter list...".into());

                match find_all_network_adapters() {
                    Ok(adapter_list) => {
                        let model_items: Vec<StandardListViewItem> = adapter_list
                            .iter()
                            .map(|a| {
                                StandardListViewItem::from(format!("{} ({})", a.name, a.adapter_type).as_str())
                            })
                            .collect();

                        *adapters_clone.borrow_mut() = adapter_list;
                        ui.set_adapter_list(ModelRc::new(VecModel::from(model_items)));
                        ui.set_status_message(
                            format!("Found {} network adapter(s)", adapters_clone.borrow().len())
                                .into(),
                        );
                    }
                    Err(e) => {
                        ui.set_status_message(format!("Error refreshing adapters: {}", e).into());
                    }
                }

                ui.set_is_loading(false);
            }
        });
    }

    // Handle repair button
    {
        let ui_weak = ui.as_weak();
        let adapters_clone = adapters.clone();

        ui.on_repair_selected(move |index| {
            if let Some(ui) = ui_weak.upgrade() {
                let idx = index as usize;
                let adapters_borrowed = adapters_clone.borrow();

                if idx < adapters_borrowed.len() {
                    let adapter = &adapters_borrowed[idx];
                    ui.set_is_loading(true);
                    ui.set_status_message(
                        format!("Repairing {}...", adapter.name).into(),
                    );

                    match reload_driver_for_device(&adapter.device_id) {
                        Ok(_) => {
                            ui.set_status_message(
                                format!("Successfully repaired: {}", adapter.name).into(),
                            );
                        }
                        Err(e) => {
                            ui.set_status_message(
                                format!("Error repairing {}: {}", adapter.name, e).into(),
                            );
                        }
                    }

                    ui.set_is_loading(false);
                } else {
                    ui.set_status_message("Invalid adapter selection".into());
                }
            }
        });
    }

    ui.run().unwrap();
}
