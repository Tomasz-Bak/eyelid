//! Colors, text styles and their SGR encoding.
#![forbid(unsafe_code)]

/// ANSI Select Graphic Rendition (SGR) reset sequence.
pub const SGR_RESET: &str = "\x1b[0m";

/// A terminal color from the 16-color palette (or the terminal default).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Color {
    #[default]
    Default,
    Black,
    Red,
    Green,
    Yellow,
    Blue,
    Magenta,
    Cyan,
    White,
    Gray,
}

impl Color {
    /// SGR parameter for this color as foreground (`None` for the default color).
    fn fg_code(self) -> Option<u8> {
        self.base().map(|b| if b == 60 { 90 } else { 30 + b })
    }

    /// SGR parameter for this color as background (`None` for the default color).
    fn bg_code(self) -> Option<u8> {
        self.base().map(|b| if b == 60 { 100 } else { 40 + b })
    }

    /// Palette index 0..=7, or 60 for bright black (gray).
    fn base(self) -> Option<u8> {
        Some(match self {
            Color::Default => return None,
            Color::Black => 0,
            Color::Red => 1,
            Color::Green => 2,
            Color::Yellow => 3,
            Color::Blue => 4,
            Color::Magenta => 5,
            Color::Cyan => 6,
            Color::White => 7,
            Color::Gray => 60,
        })
    }
}

/// Foreground/background color plus attributes of a cell.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Style {
    pub fg: Color,
    pub bg: Color,
    pub bold: bool,
    pub dim: bool,
    pub underline: bool,
    pub reverse: bool,
}

impl Style {
    pub const fn new() -> Self {
        Self {
            fg: Color::Default,
            bg: Color::Default,
            bold: false,
            dim: false,
            underline: false,
            reverse: false,
        }
    }

    pub const fn fg(mut self, c: Color) -> Self {
        self.fg = c;
        self
    }

    pub const fn bg(mut self, c: Color) -> Self {
        self.bg = c;
        self
    }

    pub const fn bold(mut self) -> Self {
        self.bold = true;
        self
    }

    pub const fn dim(mut self) -> Self {
        self.dim = true;
        self
    }

    pub const fn underline(mut self) -> Self {
        self.underline = true;
        self
    }

    pub const fn reverse(mut self) -> Self {
        self.reverse = true;
        self
    }

    /// The SGR sequence that sets exactly this style from any previous state
    /// (it starts with a reset, so the default style is `ESC[0m`).
    pub fn sgr(&self) -> String {
        let mut out = String::from("\x1b[0");
        let mut push = |code: u8| {
            out.push(';');
            out.push_str(&code.to_string());
        };
        if self.bold {
            push(1);
        }
        if self.dim {
            push(2);
        }
        if self.underline {
            push(4);
        }
        if self.reverse {
            push(7);
        }
        if let Some(c) = self.fg.fg_code() {
            push(c);
        }
        if let Some(c) = self.bg.bg_code() {
            push(c);
        }
        out.push('m');
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_style_is_a_plain_reset() {
        assert_eq!(Style::new().sgr(), SGR_RESET);
    }

    #[test]
    fn sgr_encodes_attributes_and_colors() {
        let s = Style::new().bold().reverse().fg(Color::Red).bg(Color::Gray);
        assert_eq!(s.sgr(), "\x1b[0;1;7;31;100m");
        assert_eq!(Style::new().fg(Color::Gray).sgr(), "\x1b[0;90m");
        assert_eq!(
            Style::new().dim().underline().bg(Color::Blue).sgr(),
            "\x1b[0;2;4;44m"
        );
    }
}
