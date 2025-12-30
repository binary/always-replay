use std::ffi::c_void;
use std::mem::size_of;
use windows::Win32::Foundation::{CloseHandle, FreeLibrary, HANDLE};
use windows::Win32::System::Diagnostics::Debug::{ReadProcessMemory, WriteProcessMemory};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows::Win32::System::Memory::{
    PAGE_EXECUTE_READWRITE, PAGE_PROTECTION_FLAGS, VirtualProtectEx,
};
use windows::Win32::System::Threading::{
    OpenProcess, PROCESS_VM_OPERATION, PROCESS_VM_READ, PROCESS_VM_WRITE,
};
use windows::core::{s, w};

#[allow(non_camel_case_types)]
struct handle_guard(HANDLE);

impl handle_guard {
    fn new(handle: HANDLE) -> Self {
        Self(handle)
    }

    fn get_raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for handle_guard {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

#[allow(non_camel_case_types)]
struct process {
    handle: handle_guard,
}

impl process {
    fn open(pid: u32) -> Result<Self, String> {
        let handle = unsafe {
            OpenProcess(
                PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ,
                false,
                pid,
            )
            .map_err(|e| format!("OpenProcess failed: {e}"))?
        };

        Ok(Self {
            handle: handle_guard::new(handle),
        })
    }

    fn read(&self, addr: *const c_void, buffer: &mut [u8]) -> Result<(), String> {
        unsafe {
            ReadProcessMemory(
                self.handle.get_raw(),
                addr,
                buffer.as_mut_ptr() as *mut c_void,
                buffer.len(),
                None,
            )
            .map_err(|e| format!("ReadProcessMemory failed: {e}"))
        }
    }

    fn write(&self, addr: *const c_void, data: &[u8]) -> Result<(), String> {
        unsafe {
            WriteProcessMemory(
                self.handle.get_raw(),
                addr,
                data.as_ptr() as *const c_void,
                data.len(),
                None,
            )
            .map_err(|e| format!("WriteProcessMemory failed: {e}"))
        }
    }

    fn protect(
        &self,
        addr: *const c_void,
        size: usize,
        new_protect: PAGE_PROTECTION_FLAGS,
    ) -> Result<PAGE_PROTECTION_FLAGS, String> {
        let mut old_protect = PAGE_PROTECTION_FLAGS::default();
        unsafe {
            VirtualProtectEx(
                self.handle.get_raw(),
                addr,
                size,
                new_protect,
                &mut old_protect,
            )
            .map_err(|e| format!("VirtualProtectEx failed: {e}"))?;
        }
        Ok(old_protect)
    }
}

#[allow(non_upper_case_globals)]
const patch_bytes: [u8; 17] = [
    0x48, 0x85, 0xD2, // test rdx, rdx
    0x74, 0x06, // jz skip
    0xC7, 0x02, 0x00, 0x00, 0x00, 0x00, // mov dword ptr [rdx], 0
    0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax, 1
    0xC3, // ret
];

fn find_main_process() -> Result<process, String> {
    unsafe {
        let snapshot = handle_guard::new(
            CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
                .map_err(|e| format!("CreateToolhelp32Snapshot failed: {e}"))?,
        );

        let mut entry = PROCESSENTRY32W {
            dwSize: size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };

        let mut best: Option<(u32, i32)> = None;

        if Process32FirstW(snapshot.get_raw(), &mut entry).is_ok() {
            loop {
                let name = String::from_utf16_lossy(&entry.szExeFile);
                let name = name.trim_end_matches('\0');

                if name.eq_ignore_ascii_case("nvcontainer.exe") {
                    let is_higher = best
                        .map(|(_, base_priority)| entry.pcPriClassBase > base_priority)
                        .unwrap_or(true);

                    if is_higher {
                        best = Some((entry.th32ProcessID, entry.pcPriClassBase));
                    }
                }

                if Process32NextW(snapshot.get_raw(), &mut entry).is_err() {
                    break;
                }
            }
        }

        let (pid, _) = best.ok_or("nvcontainer.exe not found")?;

        println!("found nvcontainer.exe: {pid}");
        process::open(pid)
    }
}

pub fn patch() -> Result<(), String> {
    let process = find_main_process()?;

    let addr = unsafe {
        let user32 =
            LoadLibraryW(w!("user32.dll")).map_err(|e| format!("LoadLibraryW failed: {e}"))?;

        let addr = GetProcAddress(user32, s!("GetWindowDisplayAffinity"))
            .ok_or("GetWindowDisplayAffinity not found")?;

        let _ = FreeLibrary(user32);

        addr as *const c_void
    };

    let mut current = [0u8; patch_bytes.len()];
    process.read(addr, &mut current)?;

    if current == patch_bytes {
        return Err("nvcontainer.exe is already patched".into());
    }

    let old_protect = process.protect(addr, patch_bytes.len(), PAGE_EXECUTE_READWRITE)?;
    let write_result = process.write(addr, &patch_bytes);
    let restore_result = process.protect(addr, patch_bytes.len(), old_protect);

    write_result?;
    restore_result?;

    Ok(())
}
