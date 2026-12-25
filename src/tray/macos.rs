// Premultiplied black with an antialiased alpha mask. The status bar supplies the tint.
fn helmet_at(size: usize) -> Vec<u8> {
    let mut pixels = vec![0; size * size * 4];
    for (i, pixel) in pixels.as_chunks_mut::<4>().0.iter_mut().enumerate() {
        let mut samples = 0;
        for a in 0..4 {
            for b in 0..4 {
                let x =
                    (((i % size) as f64 + (a as f64 + 0.5) / 4.) * 36. / size as f64 - 18.).abs();
                let y = ((i / size) as f64 + (b as f64 + 0.5) / 4.) * 36. / size as f64;
                let shell = x * x + (y - 17.).powi(2) <= 14. * 14.
                    || (x < 15. && (16.0..=24.0).contains(&y));
                let visor = (x - 6.).max(0.).powi(2) + (y - 19.).powi(2) <= 5.5 * 5.5;
                if shell && !visor {
                    samples += 1;
                }
            }
        }
        pixel[3] = (255 * samples / 16) as u8;
    }
    pixels
}

fn helmet() -> [u8; 36 * 36 * 4] {
    helmet_at(36).try_into().unwrap()
}

const START_RECORDING: isize = 4;
const STOP_RECORDING: isize = 5;

pub(crate) fn recording_entry(
    panel: &crate::overlay::panel::QuickPanel,
) -> Option<(isize, &'static str)> {
    use crate::overlay::PanelAction;
    let (label, action) = panel.recording_action()?;
    let tag = match action {
        PanelAction::StartRecording => START_RECORDING,
        PanelAction::StopRecording => STOP_RECORDING,
        _ => return None,
    };
    Some((tag, label))
}

#[cfg(target_os = "macos")]
pub(super) fn start() -> std::sync::Arc<dyn super::TrayHost> {
    native::start()
}

#[cfg(test)]
mod tests {
    #[test]
    fn template_helmet_has_clear_edges_and_transparent_visor() {
        let pixels = super::helmet();
        let alpha = |x: usize, y: usize| pixels[(y * 36 + x) * 4 + 3];
        assert_eq!(alpha(18, 5), 255);
        assert_eq!(alpha(18, 19), 0);
        assert_eq!(alpha(18, 29), 255);
        for y in 0..36 {
            assert_eq!(alpha(0, y), 0);
            for x in 0..36 {
                assert_eq!(alpha(x, y), alpha(35 - x, y));
            }
        }
        assert!(pixels.as_chunks::<4>().0.iter().all(|p| p[..3] == [0; 3]));
        let scale3 = super::helmet_at(54);
        let alpha3 = |x: usize, y: usize| scale3[(y * 54 + x) * 4 + 3];
        assert_eq!(alpha3(27, 8), 255);
        assert_eq!(alpha3(27, 28), 0);
        for y in 0..54 {
            for x in 0..27 {
                assert_eq!(alpha3(x, y), alpha3(53 - x, y));
            }
        }
    }
}

#[cfg(target_os = "macos")]
mod native {
    use crate::{
        desktop::macos::objc::{Id, NO, ObjcBool, YES, class, msg, rgba_bitmap, sel_registerName},
        i18n::{I18nCatalog, MsgKey},
        overlay::{
            NativeOverlay,
            panel::{PanelAction, QuickPanel},
        },
        tray::{TrayAvailability, TrayHost},
    };
    use core_graphics::{base::CGFloat, display::CGSize};
    use futures::stream::{self, BoxStream};
    use std::{
        cell::RefCell,
        collections::HashMap,
        ffi::{CString, c_char, c_void},
        ptr::null_mut,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
    };
    use tokio::sync::{broadcast, watch};

    // NSStatusBar.h defines NSVariableStatusItemLength inline.
    const NS_VARIABLE_STATUS_ITEM_LENGTH: CGFloat = -1.0;
    unsafe extern "C" {
        fn objc_allocateClassPair(parent: Id, name: *const c_char, extra: usize) -> Id;
        fn objc_registerClassPair(class: Id);
        fn objc_disposeClassPair(class: Id);
        fn class_addMethod(
            class: Id,
            selector: Id,
            implementation: *const c_void,
            types: *const c_char,
        ) -> ObjcBool;
    }

    struct Host {
        id: usize,
        availability: watch::Sender<TrayAvailability>,
        actions: broadcast::Sender<PanelAction>,
    }

    pub(super) fn start() -> Arc<dyn TrayHost> {
        static NEXT: AtomicUsize = AtomicUsize::new(1);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let availability = watch::channel(TrayAvailability::Unavailable).0;
        let actions = broadcast::channel(32).0;
        let host = Arc::new(Host {
            id,
            availability: availability.clone(),
            actions: actions.clone(),
        });
        NativeOverlay::dispatch_appkit(move || {
            if let Some(item) = Item::attach(actions, availability.clone()) {
                ITEMS.with_borrow_mut(|items| items.insert(id, item));
                availability.send_replace(TrayAvailability::Available);
            }
        });
        host
    }

    impl TrayHost for Host {
        fn availability(&self) -> watch::Receiver<TrayAvailability> {
            self.availability.subscribe()
        }
        fn actions(&self) -> BoxStream<'static, PanelAction> {
            Box::pin(stream::unfold(
                self.actions.subscribe(),
                |mut rx| async move {
                    loop {
                        match rx.recv().await {
                            Ok(action) => return Some((action, rx)),
                            Err(broadcast::error::RecvError::Closed) => return None,
                            Err(broadcast::error::RecvError::Lagged(_)) => continue,
                        }
                    }
                },
            ))
        }
        fn update(&self, panel: QuickPanel) -> std::io::Result<()> {
            let id = self.id;
            let replay = match panel.replay_action() {
                Some(PanelAction::ReplayHistory {
                    session_id,
                    timestamp_ms,
                }) => Some((session_id, timestamp_ms)),
                _ => None,
            };
            NativeOverlay::dispatch_appkit(move || {
                ITEMS.with_borrow(|items| {
                    if let Some(item) = items.get(&id) {
                        *item.replay.borrow_mut() = replay;
                        item.menu(&panel, replay.is_some());
                    }
                })
            });
            Ok(())
        }
    }
    impl Drop for Host {
        fn drop(&mut self) {
            let id = self.id;
            NativeOverlay::dispatch_appkit(move || {
                ITEMS.with_borrow_mut(|items| items.remove(&id));
            });
        }
    }

    // Only the AppKit thread ever owns a native reference. A host may outlive
    // run_with_appkit, so release any remaining registrations before it returns.
    thread_local! {
    static ITEMS:RefCell<HashMap<usize,Item>>=RefCell::new(HashMap::new());
    }
    impl NativeOverlay {
        pub(crate) fn clear_status_items() {
            ITEMS.with_borrow_mut(|items| items.clear());
        }
    }
    struct Item {
        status: Id,
        target: Id,
        menu: RefCell<Id>,
        actions: broadcast::Sender<PanelAction>,
        availability: watch::Sender<TrayAvailability>,
        replay: RefCell<Option<(uuid::Uuid, u64)>>,
    }

    fn is_context_click(status: Id, sender: Id) -> bool {
        unsafe {
            // The panel entry in the menu also has tag zero.
            if sender != msg!(status, c"button", Id) {
                return false;
            }
            let app = msg!(class(c"NSApplication"), c"sharedApplication", Id);
            let event = msg!(app, c"currentEvent", Id);
            matches!(msg!(event, c"type", usize), 3 | 4)
                || msg!(event, c"modifierFlags", usize) & (1usize << 18) != 0
        }
    }

    const RAYNE_ADD_FOLDER: isize = 10;
    const RAYNE_START_SCREEN: isize = 11;
    const RAYNE_STOP_SCREEN: isize = 12;
    const RAYNE_OPEN_AUDIT: isize = 13;

    fn spawn_rayne_tray_command(tag: isize) {
        std::thread::spawn(move || {
            let Ok(exe) = std::env::current_exe() else {
                return;
            };
            match tag {
                RAYNE_ADD_FOLDER => {
                    let _ = std::process::Command::new(exe)
                        .args(["rayne", "pick-folder"])
                        .status();
                }
                RAYNE_START_SCREEN => {
                    let _ = std::process::Command::new(exe)
                        .args(["rayne", "screen-session", "--minutes", "15", "--mode", "step-confirm"])
                        .status();
                }
                RAYNE_STOP_SCREEN => {
                    let _ = std::process::Command::new(exe)
                        .args(["rayne", "screen-session", "--stop"])
                        .status();
                }
                RAYNE_OPEN_AUDIT => {
                    if let Ok(dir) = crate::rayne_bridge::config_dir() {
                        let log = dir.join("audit.jsonl");
                        let _ = std::process::Command::new("open").arg(log).status();
                    }
                }
                _ => {}
            }
        });
    }

    extern "C" fn perform(target: Id, _cmd: Id, sender: Id) {
        let tag = unsafe { msg!(sender, c"tag", isize) };
        if matches!(
            tag,
            RAYNE_ADD_FOLDER | RAYNE_START_SCREEN | RAYNE_STOP_SCREEN | RAYNE_OPEN_AUDIT
        ) {
            spawn_rayne_tray_command(tag);
            return;
        }
        let popup = ITEMS.with(|items| {
            let items = items.try_borrow().ok()?;
            let item = items.values().find(|item| item.target == target)?;
            let action = match tag {
                0 if is_context_click(item.status, sender) => {
                    let menu = *item.menu.borrow();
                    if menu.is_null() {
                        return None;
                    }
                    let status = unsafe { msg!(item.status, c"retain", Id) };
                    return Some((status, sender, menu));
                }
                1 => PanelAction::OpenConsole,
                2 => PanelAction::Quit,
                super::START_RECORDING => PanelAction::StartRecording,
                super::STOP_RECORDING => PanelAction::StopRecording,
                3 => {
                    let (session_id, timestamp_ms) = (*item.replay.borrow())?;
                    PanelAction::ReplayHistory {
                        session_id,
                        timestamp_ms,
                    }
                }
                _ => PanelAction::TogglePanel,
            };
            let _ = item.actions.send(action);
            None
        });
        // AppKit can dispatch menu actions and remove the item while tracking the menu.
        if let Some((status, button, menu)) = popup {
            unsafe {
                msg!(status, c"setMenu:", (), Id => menu);
                msg!(button, c"performClick:", (), Id => null_mut());
                msg!(status, c"setMenu:", (), Id => null_mut());
                msg!(status, c"release", ());
            }
        }
    }

    fn target_class() -> Id {
        let name = c"DeskDiveTrayTarget";
        let existing = class(name);
        if !existing.is_null() {
            return existing;
        }
        unsafe {
            let cls = objc_allocateClassPair(class(c"NSObject"), name.as_ptr(), 0);
            if cls.is_null() {
                return cls;
            }
            if class_addMethod(
                cls,
                sel_registerName(c"performAction:".as_ptr()),
                perform as *const c_void,
                c"v@:@".as_ptr(),
            ) == NO
            {
                objc_disposeClassPair(cls);
                return null_mut();
            }
            objc_registerClassPair(cls);
            cls
        }
    }

    fn template() -> Id {
        unsafe {
            let size = CGSize::new(18., 18.);
            let image =
                msg!(msg!(class(c"NSImage"), c"alloc", Id), c"initWithSize:", Id, CGSize => size);
            msg!(image, c"autorelease", Id);
            for (side, pixels) in [(36, super::helmet().to_vec()), (54, super::helmet_at(54))] {
                let rep = rgba_bitmap(side, side);
                if rep.is_null() {
                    return null_mut();
                }
                let dst = msg!(rep, c"bitmapData", *mut u8);
                if dst.is_null() {
                    return null_mut();
                }
                std::ptr::copy_nonoverlapping(pixels.as_ptr(), dst, pixels.len());
                msg!(rep, c"setSize:", (), CGSize => size);
                msg!(image, c"addRepresentation:", (), Id => rep);
            }
            msg!(image, c"setTemplate:", (), ObjcBool => YES);
            image
        }
    }

    impl Item {
        fn attach(
            actions: broadcast::Sender<PanelAction>,
            availability: watch::Sender<TrayAvailability>,
        ) -> Option<Self> {
            unsafe {
                let image = template();
                if image.is_null() {
                    return None;
                }
                let bar = msg!(class(c"NSStatusBar"), c"systemStatusBar", Id);
                let status = msg!(bar, c"statusItemWithLength:", Id, CGFloat => NS_VARIABLE_STATUS_ITEM_LENGTH);
                if status.is_null() {
                    return None;
                }
                let item = Self {
                    status: msg!(status, c"retain", Id),
                    target: msg!(target_class(), c"new", Id),
                    menu: RefCell::new(null_mut()),
                    actions,
                    availability,
                    replay: RefCell::new(None),
                };
                let button = msg!(status, c"button", Id);
                if button.is_null() || item.target.is_null() {
                    return None;
                }
                msg!(button, c"setImage:", (), Id => image);
                msg!(button, c"setTag:", (), isize => 0);
                msg!(button, c"setTarget:", (), Id => item.target);
                msg!(button, c"setAction:", (), Id => sel_registerName(c"performAction:".as_ptr()));
                msg!(button, c"sendActionOn:", isize, usize => (1usize << 2) | (1usize << 3));
                item.menu(&QuickPanel::default(), false);
                Some(item)
            }
        }

        fn menu(&self, panel: &QuickPanel, has_replay: bool) {
            let catalog = I18nCatalog::new(panel.settings.locale);
            unsafe {
                let menu = msg!(class(c"NSMenu"), c"new", Id);
                if menu.is_null() {
                    return;
                }
                msg!(menu, c"autorelease", Id);
                let empty = msg!(class(c"NSString"), c"string", Id);
                let mut entries = vec![
                    (0isize, catalog.text(MsgKey::PanelTitle)),
                    (1, catalog.text(MsgKey::PanelOpenConsole)),
                    (2, catalog.text(MsgKey::PanelQuit)),
                ];
                if has_replay {
                    entries.insert(2, (3, catalog.text(MsgKey::BtnReplay)));
                }
                if let Some(recording) = super::recording_entry(panel) {
                    entries.insert(entries.len() - 1, recording);
                }
                let rayne_entries = [
                    (RAYNE_ADD_FOLDER, "Rayne: Add Approved Folder…"),
                    (RAYNE_START_SCREEN, "Rayne: Start 15m Screen Session"),
                    (RAYNE_STOP_SCREEN, "Rayne: Stop Screen Session"),
                    (RAYNE_OPEN_AUDIT, "Rayne: Open Audit Log"),
                ];
                for item_entry in rayne_entries {
                    entries.insert(entries.len() - 1, item_entry);
                }
                for (tag, label) in entries {
                    let Ok(title) = CString::new(label) else {
                        return;
                    };
                    let title = msg!(class(c"NSString"), c"stringWithUTF8String:", Id, *const c_char => title.as_ptr());
                    if title.is_null() || empty.is_null() {
                        return;
                    }
                    let entry = msg!(menu, c"addItemWithTitle:action:keyEquivalent:", Id,
                        Id => title,
                        Id => sel_registerName(c"performAction:".as_ptr()),
                        Id => empty);
                    msg!(entry, c"setTarget:", (), Id => self.target);
                    msg!(entry, c"setTag:", (), isize => tag);
                }
                let previous = self.menu.replace(msg!(menu, c"retain", Id));
                if !previous.is_null() {
                    msg!(previous, c"release", ());
                }
                if let Ok(text) = CString::new(panel.tray_tooltip()) {
                    let button = msg!(self.status, c"button", Id);
                    let tooltip = msg!(class(c"NSString"),c"stringWithUTF8String:",Id,*const c_char=>text.as_ptr());
                    msg!(button,c"setToolTip:",(),Id=>tooltip);
                }
            }
        }
    }
    impl Drop for Item {
        fn drop(&mut self) {
            self.availability
                .send_replace(TrayAvailability::Unavailable);
            unsafe {
                let button = msg!(self.status, c"button", Id);
                msg!(button, c"setTarget:", (), Id => null_mut());
                let menu = *self.menu.get_mut();
                if !menu.is_null() {
                    msg!(menu, c"release", ());
                }
                let bar = msg!(class(c"NSStatusBar"), c"systemStatusBar", Id);
                msg!(bar, c"removeStatusItem:", (), Id => self.status);
                msg!(self.status, c"release", ());
                msg!(self.target, c"release", ());
            }
        }
    }
}
