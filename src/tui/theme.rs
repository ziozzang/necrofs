//! Colors of the classic two-panel managers. Every state is also written as text.
use super::screen::Style;

#[derive(Clone, Copy)]
pub(super) struct Theme {
    color: bool,
}

const fn paint(fg: u8, bg: u8) -> Style {
    Style {
        fg: Some(fg),
        bg: Some(bg),
        bold: false,
        reverse: false,
        underline: false,
    }
}

const fn plain(bold: bool, reverse: bool, underline: bool) -> Style {
    Style {
        fg: None,
        bg: None,
        bold,
        reverse,
        underline,
    }
}

macro_rules! roles {
    ($($name:ident: $color:expr, $mono:expr;)+) => {
        $(pub(super) fn $name(self) -> Style {
            if self.color { $color } else { $mono }
        })+
    };
}

impl Theme {
    pub(super) fn new(color: bool) -> Self {
        Self { color }
    }
    roles! {
        panel: paint(14, 4), plain(false, false, false);
        folder: paint(15, 4), plain(true, false, false);
        faint: paint(7, 4), plain(false, false, false);
        marked: paint(11, 4), plain(true, false, false);
        good: paint(10, 4), plain(false, false, false);
        damaged: paint(13, 4), plain(true, false, false);
        heading: paint(11, 4), plain(true, false, false);
        cursor: paint(0, 6), plain(false, true, false);
        cursor_marked: paint(11, 6), plain(true, true, false);
        idle_cursor: paint(15, 4), plain(false, false, true);
        title: paint(0, 6), plain(true, true, false);
        menu: paint(0, 6), plain(false, true, false);
        menu_key: paint(15, 6), plain(true, true, false);
        menu_open: paint(15, 0), plain(true, false, false);
        key: paint(15, 0), plain(true, false, false);
        key_label: paint(0, 6), plain(false, true, false);
        status: paint(7, 0), plain(false, false, false);
        alert: paint(11, 0), plain(true, false, false);
        dialog: paint(0, 7), plain(false, false, false);
        dialog_title: paint(4, 7), plain(true, false, false);
        dialog_strong: paint(4, 7), plain(true, false, false);
        input: paint(0, 6), plain(false, false, true);
        button: paint(15, 4), plain(false, true, false);
        error: paint(15, 1), plain(false, false, false);
        error_title: paint(11, 1), plain(true, false, false);
        error_strong: paint(11, 1), plain(true, false, false);
        shadow: paint(8, 0), plain(false, false, false);
        bar_full: paint(4, 7), plain(false, false, false);
    }
}
