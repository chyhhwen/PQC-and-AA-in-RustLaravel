//! 兩支量測程式共用：固定核心、CPU 名稱、百分位數。

use std::{env, fs};

/// 輸入是排序過的奈秒，輸出是微秒。
pub fn percentile(sorted: &[u64], p: f64) -> f64 {
    sorted[((sorted.len() - 1) as f64 * p).round() as usize] as f64 / 1000.0
}

/// 固定在一個邏輯核心並提高優先權，減少排程干擾。
#[cfg(windows)]
pub fn pin() -> bool {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentThread() -> isize;
        fn GetCurrentProcess() -> isize;
        fn SetThreadAffinityMask(thread: isize, mask: usize) -> usize;
        fn SetPriorityClass(process: isize, class: u32) -> i32;
    }
    const HIGH_PRIORITY_CLASS: u32 = 0x80;
    // SAFETY: 兩個 handle 都是永遠有效的虛擬 handle，其他參數都是純數值。
    unsafe {
        SetThreadAffinityMask(GetCurrentThread(), 1 << 4) != 0
            && SetPriorityClass(GetCurrentProcess(), HIGH_PRIORITY_CLASS) != 0
    }
}

/// 固定在目前的邏輯核心；要指定核心就用 `taskset -c N` 執行。優先權要 root 才能提高，所以不動。
#[cfg(target_os = "linux")]
pub fn pin() -> bool {
    unsafe extern "C" {
        fn sched_getcpu() -> i32;
        fn sched_setaffinity(pid: i32, size: usize, mask: *const u64) -> i32;
    }
    let mut mask = [0u64; 16];
    // SAFETY: 沒有參數，只回傳核心編號，失敗時是 -1。
    let Ok(cpu) = usize::try_from(unsafe { sched_getcpu() }) else {
        return false;
    };
    let Some(word) = mask.get_mut(cpu / 64) else {
        return false;
    };
    *word = 1 << (cpu % 64);
    // SAFETY: mask 在呼叫期間有效，size 就是它的 bytes 數；pid 0 代表目前的執行緒。
    unsafe { sched_setaffinity(0, size_of_val(&mask), mask.as_ptr()) == 0 }
}

#[cfg(not(any(windows, target_os = "linux")))]
pub fn pin() -> bool {
    false
}

pub fn cpu_name() -> String {
    if let Ok(name) = env::var("PROCESSOR_IDENTIFIER") {
        return name;
    }
    fs::read_to_string("/proc/cpuinfo")
        .ok()
        .and_then(|info| {
            let line = info.lines().find(|l| l.starts_with("model name"))?;
            Some(line.split_once(':')?.1.trim().to_owned())
        })
        .unwrap_or_else(|| "未知".to_owned())
}
