//! Finds and shows NDI® sources with NDI's own library, which is loaded when it
//! is needed and has to be installed: its licence keeps it out of AvaScan.
//! NDI® is a registered trademark of Vizrt NDI AB, <https://ndi.video>.

use super::Screen;
use crate::tools::stream::{failed, Address};
use crate::tools::{Ctx, Runner};
use jpeg_encoder::{ColorType, Encoder};
use libloading::{Library, Symbol};
use std::ffi::{c_char, c_int, c_void, CStr, CString};
use std::io;
use std::net::SocketAddrV4;
use std::path::PathBuf;
use std::ptr;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

const QUALITY: u8 = 70;
/// Shortest time between two pictures: enough to judge a source, and light
/// enough for small devices.
const PICTURE_INTERVAL: Duration = Duration::from_millis(60);
const CAPTURE_TIMEOUT_MS: u32 = 200;
/// A source that sends nothing for this long is reported.
const SILENCE: Duration = Duration::from_secs(5);
/// Bytes of a pixel.
const PIXEL: usize = 4;

/// The library by version, newest first: the variable its installer sets, and its file.
#[cfg(windows)]
const VERSIONS: [(&str, &str); 2] = [
    ("NDI_RUNTIME_DIR_V6", "Processing.NDI.Lib.x64.dll"),
    ("NDI_RUNTIME_DIR_V5", "Processing.NDI.Lib.x64.dll"),
];
#[cfg(target_os = "macos")]
const VERSIONS: [(&str, &str); 2] = [
    ("NDI_RUNTIME_DIR_V6", "libndi.dylib"),
    ("NDI_RUNTIME_DIR_V5", "libndi.dylib"),
];
#[cfg(not(any(windows, target_os = "macos")))]
const VERSIONS: [(&str, &str); 2] = [
    ("NDI_RUNTIME_DIR_V6", "libndi.so.6"),
    ("NDI_RUNTIME_DIR_V5", "libndi.so.5"),
];

/// Where the library is when no variable tells.
#[cfg(windows)]
const FOLDERS: [&str; 0] = [];
#[cfg(target_os = "macos")]
const FOLDERS: [&str; 2] = ["/usr/local/lib", "/Library/NDI SDK for Apple/lib/macOS"];
#[cfg(not(any(windows, target_os = "macos")))]
const FOLDERS: [&str; 2] = ["/usr/local/lib", "/usr/lib"];

#[cfg(windows)]
const WHERE_TO_GET: &str = "Install it from http://ndi.link/NDIRedistV6";
#[cfg(target_os = "macos")]
const WHERE_TO_GET: &str = "Install it from http://ndi.link/NDIRedistV6Apple";
#[cfg(not(any(windows, target_os = "macos")))]
const WHERE_TO_GET: &str =
    "Copy libndi.so.6 from the NDI SDK for Linux (https://ndi.video) to /usr/local/lib";

#[repr(C)]
struct Source {
    name: *const c_char,
    address: *const c_char,
}

#[repr(C)]
struct Settings {
    source: Source,
    color_format: c_int,
    bandwidth: c_int,
    allow_fields: bool,
    receiver_name: *const c_char,
}

#[repr(C)]
struct Frame {
    width: c_int,
    height: c_int,
    format: c_int,
    rate: [c_int; 2],
    aspect_ratio: f32,
    fields: c_int,
    timecode: i64,
    data: *const u8,
    stride: c_int,
    metadata: *const c_char,
    timestamp: i64,
}

type Create = unsafe extern "C" fn(*const Settings) -> *mut c_void;
type Destroy = unsafe extern "C" fn(*mut c_void);
type Capture =
    unsafe extern "C" fn(*mut c_void, *mut Frame, *mut c_void, *mut c_void, u32) -> c_int;
type Free = unsafe extern "C" fn(*mut c_void, *const Frame);
type Connections = unsafe extern "C" fn(*mut c_void) -> c_int;

const RGBX: c_int = 2;
const LOWEST_BANDWIDTH: c_int = 0;
const VIDEO: c_int = 1;

struct Ndi {
    create: Symbol<'static, Create>,
    destroy: Symbol<'static, Destroy>,
    capture: Symbol<'static, Capture>,
    free: Symbol<'static, Free>,
    connections: Symbol<'static, Connections>,
    create_finder: Symbol<'static, CreateFinder>,
    destroy_finder: Symbol<'static, Destroy>,
    list_sources: Symbol<'static, ListSources>,
}

/// The library, which stays loaded once it was found.
fn library() -> io::Result<&'static Ndi> {
    static NDI: OnceLock<Ndi> = OnceLock::new();
    if let Some(ndi) = NDI.get() {
        return Ok(ndi);
    }
    let Some(file) = installed() else {
        return Err(failed(format!(
            "The NDI library is not installed on the computer that runs AvaScan. {WHERE_TO_GET}"
        )));
    };
    // SAFETY: loads the vendor's library from the folder it is installed in.
    let ndi = unsafe { load(&file) };
    let ndi = ndi.map_err(|e| failed(format!("Cannot use {}: {e}", file.display())))?;
    Ok(NDI.get_or_init(|| ndi))
}

fn installed() -> Option<PathBuf> {
    let told = VERSIONS
        .iter()
        .filter_map(|(variable, file)| Some(PathBuf::from(std::env::var_os(variable)?).join(file)));
    let usual = VERSIONS
        .iter()
        .flat_map(|(_, file)| FOLDERS.map(|folder| PathBuf::from(folder).join(file)));
    told.chain(usual)
        .find(|file| file.is_absolute() && file.is_file())
}

/// # Safety
/// `file` must be the NDI library: its functions have the types given here,
/// which follow the headers NDI publishes.
unsafe fn load(file: &PathBuf) -> Result<Ndi, Box<dyn std::error::Error>> {
    let library: &'static Library = Box::leak(Box::new(Library::new(file)?));
    let initialize: Symbol<unsafe extern "C" fn() -> bool> = library.get(b"NDIlib_initialize")?;
    if !initialize() {
        return Err("it does not support this processor".into());
    }
    Ok(Ndi {
        create: library.get(b"NDIlib_recv_create_v3")?,
        destroy: library.get(b"NDIlib_recv_destroy")?,
        capture: library.get(b"NDIlib_recv_capture_v2")?,
        free: library.get(b"NDIlib_recv_free_video_v2")?,
        connections: library.get(b"NDIlib_recv_get_no_connections")?,
        create_finder: library.get(b"NDIlib_find_create_v2")?,
        destroy_finder: library.get(b"NDIlib_find_destroy")?,
        list_sources: library.get(b"NDIlib_find_get_current_sources")?,
    })
}

/// A connection to a source, which asks for its small preview picture.
struct Receiver {
    ndi: &'static Ndi,
    instance: *mut c_void,
}

impl Receiver {
    fn connect(address: &str) -> io::Result<Self> {
        let ndi = library()?;
        let address = CString::new(address)?;
        let settings = Settings {
            source: Source {
                name: ptr::null(),
                address: address.as_ptr(),
            },
            color_format: RGBX,
            bandwidth: LOWEST_BANDWIDTH,
            allow_fields: false,
            receiver_name: c"AvaScan".as_ptr(),
        };
        // SAFETY: the library copies the settings, which live until it returns.
        let instance = unsafe { (ndi.create)(&settings) };
        if instance.is_null() {
            return Err(failed("The NDI library cannot connect"));
        }
        Ok(Self { ndi, instance })
    }

    /// Hands the next picture to `show`, if one arrives in time.
    fn capture(&self, show: impl FnOnce(u16, u16, &[u8])) -> bool {
        // SAFETY: zeros are valid for every field.
        let mut frame: Frame = unsafe { std::mem::zeroed() };
        let none = ptr::null_mut();
        // SAFETY: the instance is valid until `drop`; sound and metadata may be null.
        let kind = unsafe {
            (self.ndi.capture)(self.instance, &mut frame, none, none, CAPTURE_TIMEOUT_MS)
        };
        if kind != VIDEO {
            return false;
        }
        if let Some((width, height, pixels)) = pixels(&frame) {
            show(width, height, &pixels);
        }
        // SAFETY: the frame came from this instance and is not used any more.
        unsafe { (self.ndi.free)(self.instance, &frame) };
        true
    }

    fn is_connected(&self) -> bool {
        // SAFETY: the instance is valid until `drop`.
        unsafe { (self.ndi.connections)(self.instance) > 0 }
    }
}

impl Drop for Receiver {
    fn drop(&mut self) {
        // SAFETY: nothing uses the instance after this.
        unsafe { (self.ndi.destroy)(self.instance) }
    }
}

#[repr(C)]
struct Search {
    show_local_sources: bool,
    groups: *const c_char,
    extra_ips: *const c_char,
}

type CreateFinder = unsafe extern "C" fn(*const Search) -> *mut c_void;
type ListSources = unsafe extern "C" fn(*mut c_void, *mut u32) -> *const Source;

/// Looks for sources all the time, the way every NDI program does.
pub struct Finder {
    ndi: &'static Ndi,
    instance: *mut c_void,
}

impl Finder {
    /// `None` without the library.
    pub fn new() -> Option<Self> {
        let ndi = library().ok()?;
        let search = Search {
            show_local_sources: true,
            groups: ptr::null(),
            extra_ips: ptr::null(),
        };
        // SAFETY: the library copies the settings; null means its own defaults.
        let instance = unsafe { (ndi.create_finder)(&search) };
        (!instance.is_null()).then_some(Self { ndi, instance })
    }

    /// The names of the sources known now, with their addresses.
    pub fn sources(&self) -> Vec<(String, Option<SocketAddrV4>)> {
        let mut count = 0;
        // SAFETY: the instance is valid until `drop`.
        let list = unsafe { (self.ndi.list_sources)(self.instance, &mut count) };
        if list.is_null() {
            return Vec::new();
        }
        // SAFETY: the library gives this many sources, which stay until the next
        // call for this instance or until it ends. Both need `self`.
        let list = unsafe { std::slice::from_raw_parts(list, count as usize) };
        let text = |text: *const c_char| {
            // SAFETY: texts of the library end with a NUL, or are null.
            (!text.is_null()).then(|| unsafe { CStr::from_ptr(text) }.to_string_lossy())
        };
        list.iter()
            .filter_map(|source| {
                let address = text(source.address).and_then(|a| a.parse().ok());
                Some((text(source.name)?.into_owned(), address))
            })
            .collect()
    }
}

impl Drop for Finder {
    fn drop(&mut self) {
        // SAFETY: nothing uses the instance after this.
        unsafe { (self.ndi.destroy_finder)(self.instance) }
    }
}

/// The size of a picture and its pixels without gaps between the lines.
fn pixels(frame: &Frame) -> Option<(u16, u16, Vec<u8>)> {
    let (width, height) = (
        u16::try_from(frame.width).ok()?,
        u16::try_from(frame.height).ok()?,
    );
    let line = usize::from(width) * PIXEL;
    let stride = match usize::try_from(frame.stride).ok()? {
        0 => line,
        stride => stride,
    };
    if frame.data.is_null() || line == 0 || height == 0 || stride < line {
        return None;
    }
    let size = stride * (usize::from(height) - 1) + line;
    // SAFETY: the library gives this many bytes for a picture of this size.
    let data = unsafe { std::slice::from_raw_parts(frame.data, size) };
    let lines = data.chunks(stride).flat_map(|chunk| &chunk[..line]);
    Some((width, height, lines.copied().collect()))
}

pub fn viewer(address: &Address, screen: Arc<Screen>) -> io::Result<Runner> {
    let source = address.resolve(5961)?.to_string();
    library()?;
    Ok(Box::new(move |ctx| {
        if let Err(error) = play(&source, &ctx, &screen) {
            ctx.error(error.to_string());
        }
    }))
}

fn play(source: &str, ctx: &Ctx, screen: &Screen) -> io::Result<()> {
    let receiver = Receiver::connect(source)?;
    let started = Instant::now();
    let mut next = started;
    let mut last = started;
    let mut size = None;
    let mut silent = false;
    while ctx.running() {
        let arrived = receiver.capture(|width, height, pixels| {
            if size.replace((width, height)) != Some((width, height)) {
                ctx.decoded(
                    &"",
                    format!("Preview picture {width}x{height}, without sound"),
                );
            }
            let now = Instant::now();
            if now < next || screen.has_enough() {
                return;
            }
            next = now + PICTURE_INTERVAL;
            let mut jpeg = Vec::new();
            let encoder = Encoder::new(&mut jpeg, QUALITY);
            if encoder
                .encode(pixels, width, height, ColorType::Rgba)
                .is_ok()
            {
                screen.picture(started.elapsed(), &jpeg);
            }
        });
        if arrived {
            last = Instant::now();
            silent = false;
        } else if !silent && last.elapsed() > SILENCE {
            silent = true;
            ctx.error(match receiver.is_connected() {
                true => "Connected, but the source sends no picture",
                false => "The source does not answer",
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_sources_where_the_library_is_installed() {
        let Some(finder) = Finder::new() else { return };
        std::thread::sleep(Duration::from_secs(3));
        for (name, address) in finder.sources() {
            println!("{name} at {address:?}");
            assert!(name.contains('('), "{name}");
        }
    }
}
