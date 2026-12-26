//! Splitting a [`Rect`] into rows or columns by constraints.
#![forbid(unsafe_code)]

use crate::buffer::Rect;

/// How much room one part of a split takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Constraint {
    /// Exactly this many cells (clipped when the area is too small).
    Fixed(u16),
    /// `num / den` of the whole area.
    Ratio(u16, u16),
    /// A share of the space left over by the other constraints, by weight.
    Fill(u16),
    /// At least this many cells, plus an equal-weight share of the leftover space.
    Min(u16),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// Parts stacked top to bottom.
    Vertical,
    /// Parts placed left to right.
    Horizontal,
}

/// Splits `area` along `dir` into one rectangle per constraint. The parts are adjacent, in
/// order, never exceed `area`, and use all of it when a `Fill` or `Min` is present. When the
/// constraints ask for more than the area has, the later parts shrink (down to empty).
pub fn split(area: Rect, dir: Direction, constraints: &[Constraint]) -> Vec<Rect> {
    let total = match dir {
        Direction::Vertical => area.h,
        Direction::Horizontal => area.w,
    } as u32;

    let mut sizes: Vec<u32> = constraints
        .iter()
        .map(|c| match *c {
            Constraint::Fixed(n) | Constraint::Min(n) => n as u32,
            Constraint::Ratio(n, d) => {
                if d == 0 {
                    0
                } else {
                    total * n as u32 / d as u32
                }
            }
            Constraint::Fill(_) => 0,
        })
        .collect();

    let used: u32 = sizes.iter().sum();
    if used > total {
        let mut left = total;
        for s in &mut sizes {
            *s = (*s).min(left);
            left -= *s;
        }
    } else {
        let weight = |c: &Constraint| match *c {
            Constraint::Fill(w) => w as u32,
            Constraint::Min(_) => 1,
            _ => 0,
        };
        let total_weight: u32 = constraints.iter().map(weight).sum();
        let free = total - used;
        if total_weight > 0 && free > 0 {
            let mut given = 0;
            let last = constraints.iter().rposition(|c| weight(c) > 0);
            for (i, c) in constraints.iter().enumerate() {
                let w = weight(c);
                if w == 0 {
                    continue;
                }
                let share = if Some(i) == last {
                    free - given
                } else {
                    free * w / total_weight
                };
                given += share;
                sizes[i] += share;
            }
        }
    }

    let mut pos = 0u32;
    sizes
        .iter()
        .map(|&s| {
            let r = match dir {
                Direction::Vertical => Rect::new(area.x, area.y + pos as u16, area.w, s as u16),
                Direction::Horizontal => Rect::new(area.x + pos as u16, area.y, s as u16, area.h),
            };
            pos += s;
            r
        })
        .collect()
}

/// [`split`] top to bottom.
pub fn vsplit(area: Rect, constraints: &[Constraint]) -> Vec<Rect> {
    split(area, Direction::Vertical, constraints)
}

/// [`split`] left to right.
pub fn hsplit(area: Rect, constraints: &[Constraint]) -> Vec<Rect> {
    split(area, Direction::Horizontal, constraints)
}

#[cfg(test)]
mod tests {
    use super::Constraint::*;
    use super::*;

    fn heights(rs: &[Rect]) -> Vec<u16> {
        rs.iter().map(|r| r.h).collect()
    }

    #[test]
    fn header_body_footer() {
        let rs = vsplit(Rect::new(0, 0, 80, 24), &[Fixed(1), Fill(1), Fixed(2)]);
        assert_eq!(heights(&rs), vec![1, 21, 2]);
        assert_eq!(rs[1], Rect::new(0, 1, 80, 21));
        assert_eq!(rs[2].y, 22);
    }

    #[test]
    fn horizontal_ratio_and_fill_weights() {
        let rs = hsplit(Rect::new(5, 2, 100, 3), &[Ratio(1, 4), Fill(1), Fill(3)]);
        let w: Vec<u16> = rs.iter().map(|r| r.w).collect();
        assert_eq!(w, vec![25, 18, 57]);
        assert_eq!(rs[0].x, 5);
        assert_eq!(rs[1].x, 30);
        assert!(rs.iter().all(|r| r.y == 2 && r.h == 3));
        assert_eq!(w.iter().sum::<u16>(), 100);
    }

    #[test]
    fn min_takes_its_minimum_plus_a_share() {
        let rs = hsplit(Rect::new(0, 0, 50, 1), &[Min(10), Fixed(20)]);
        assert_eq!(rs[0].w, 30);
        let rs = hsplit(Rect::new(0, 0, 50, 1), &[Min(10), Fill(1)]);
        assert_eq!(rs.iter().map(|r| r.w).collect::<Vec<_>>(), [30, 20]);
    }

    #[test]
    fn oversubscribed_shrinks_later_parts_and_stays_inside() {
        let rs = vsplit(Rect::new(0, 0, 10, 5), &[Fixed(3), Fixed(4), Fixed(9)]);
        assert_eq!(heights(&rs), vec![3, 2, 0]);
        let rs = hsplit(Rect::new(0, 0, 0, 5), &[Fixed(3), Fill(1)]);
        assert!(rs.iter().all(|r| r.w == 0));
    }

    #[test]
    fn without_flexible_parts_space_is_left_over() {
        let rs = vsplit(Rect::new(0, 0, 10, 10), &[Fixed(2), Ratio(1, 2)]);
        assert_eq!(heights(&rs), vec![2, 5]);
        assert_eq!(
            heights(&vsplit(Rect::new(0, 0, 3, 3), &[Ratio(1, 0)])),
            vec![0]
        );
    }
}
