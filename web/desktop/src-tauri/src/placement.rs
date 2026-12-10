//! Where the Pocket opens (round 8, #4). Pure geometry, in physical pixels, so every taskbar edge,
//! monitor and DPI case is unit-tested without a window system.
//!
//! The Pocket appears next to the tray icon, on the taskbar's edge, and inside the monitor's work
//! area (the screen minus the taskbar), so the taskbar never covers it and it never runs off the
//! screen. With no icon position (the shortcut on Linux, or an icon hidden in the overflow) it opens
//! around the mouse pointer instead.

/// A rectangle in physical pixels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rect {
    pub x: i32,
    pub y: i32,
    pub w: i32,
    pub h: i32,
}

impl Rect {
    pub const fn new(x: i32, y: i32, w: i32, h: i32) -> Self {
        Self { x, y, w, h }
    }
    pub const fn right(&self) -> i32 {
        self.x + self.w
    }
    pub const fn bottom(&self) -> i32 {
        self.y + self.h
    }
    pub const fn center(&self) -> (i32, i32) {
        (self.x + self.w / 2, self.y + self.h / 2)
    }
    pub const fn contains(&self, px: i32, py: i32) -> bool {
        px >= self.x && px < self.right() && py >= self.y && py < self.bottom()
    }
}

/// The side of the screen the taskbar is on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Edge {
    Bottom,
    Top,
    Left,
    Right,
}

/// Which edge holds the taskbar: the side where the work area is smaller than the monitor. With an
/// auto-hidden taskbar the two are equal, so the edge nearest to the icon decides.
pub fn taskbar_edge(anchor: Rect, monitor: Rect, work: Rect) -> Edge {
    let insets = [
        (Edge::Bottom, monitor.bottom() - work.bottom()),
        (Edge::Top, work.y - monitor.y),
        (Edge::Left, work.x - monitor.x),
        (Edge::Right, monitor.right() - work.right()),
    ];
    if let Some((edge, _)) = insets
        .into_iter()
        .filter(|&(_, inset)| inset > 0)
        .max_by_key(|&(_, inset)| inset)
    {
        return edge;
    }
    let (cx, cy) = anchor.center();
    let dist = [
        (Edge::Bottom, monitor.bottom() - cy),
        (Edge::Top, cy - monitor.y),
        (Edge::Left, cx - monitor.x),
        (Edge::Right, monitor.right() - cx),
    ];
    dist.into_iter()
        .min_by_key(|&(_, d)| d)
        .map_or(Edge::Bottom, |(e, _)| e)
}

/// Keeps `size` inside `work`, with `gap` of air at the edges. A window bigger than the area is
/// pinned to its top left corner.
fn clamp(x: i32, y: i32, w: i32, h: i32, work: Rect, gap: i32) -> (i32, i32) {
    let max_x = work.right() - w - gap;
    let max_y = work.bottom() - h - gap;
    let min_x = work.x + gap;
    let min_y = work.y + gap;
    (x.min(max_x).max(min_x), y.min(max_y).max(min_y))
}

/// The top left corner for a window of `size` (w, h) next to the tray icon `anchor`.
/// `gap` is the space kept from the taskbar and the screen edges.
pub fn beside_tray_icon(
    anchor: Rect,
    size: (i32, i32),
    monitor: Rect,
    work: Rect,
    gap: i32,
) -> (i32, i32) {
    let (w, h) = size;
    let (cx, cy) = anchor.center();
    let (x, y) = match taskbar_edge(anchor, monitor, work) {
        Edge::Bottom => (cx - w / 2, work.bottom() - h - gap),
        Edge::Top => (cx - w / 2, work.y + gap),
        Edge::Left => (work.x + gap, cy - h / 2),
        Edge::Right => (work.right() - w - gap, cy - h / 2),
    };
    clamp(x, y, w, h, work, gap)
}

/// The top left corner for a window of `size` centred on the mouse pointer, inside `work`.
pub fn around_pointer(pointer: (i32, i32), size: (i32, i32), work: Rect, gap: i32) -> (i32, i32) {
    let (w, h) = size;
    clamp(pointer.0 - w / 2, pointer.1 - h / 2, w, h, work, gap)
}

/// A usable icon rectangle: tray APIs report a zero-size or empty rectangle when the icon is hidden.
pub fn usable(anchor: Rect) -> bool {
    anchor.w > 0 && anchor.h > 0
}

#[cfg(test)]
mod tests {
    use super::*;

    const W: i32 = 360;
    const H: i32 = 560;
    // A 1920x1080 monitor at the origin; the taskbar is 48 px (Windows 11 at 100%).
    const MON: Rect = Rect::new(0, 0, 1920, 1080);

    fn icon_at(x: i32, y: i32) -> Rect {
        Rect::new(x, y, 24, 24)
    }

    #[test]
    fn bottom_taskbar_puts_the_pocket_above_the_icon_inside_the_work_area() {
        let work = Rect::new(0, 0, 1920, 1032);
        let anchor = icon_at(1700, 1044);
        assert_eq!(taskbar_edge(anchor, MON, work), Edge::Bottom);
        let (x, y) = beside_tray_icon(anchor, (W, H), MON, work, 8);
        assert_eq!(y, 1032 - H - 8, "sits just above the taskbar");
        assert_eq!(x, 1712 - W / 2, "centred on the icon");
        assert!(y + H <= work.bottom());
    }

    #[test]
    fn an_icon_near_the_right_corner_keeps_the_pocket_on_screen() {
        let work = Rect::new(0, 0, 1920, 1032);
        let (x, _) = beside_tray_icon(icon_at(1890, 1044), (W, H), MON, work, 8);
        assert_eq!(x, 1920 - W - 8);
    }

    #[test]
    fn top_taskbar_hangs_the_pocket_below_it() {
        let work = Rect::new(0, 48, 1920, 1032);
        let anchor = icon_at(1700, 12);
        assert_eq!(taskbar_edge(anchor, MON, work), Edge::Top);
        let (x, y) = beside_tray_icon(anchor, (W, H), MON, work, 8);
        assert_eq!(y, 48 + 8);
        assert_eq!(x, 1712 - W / 2);
    }

    #[test]
    fn left_taskbar_puts_the_pocket_to_its_right_beside_the_icon() {
        let work = Rect::new(60, 0, 1860, 1080);
        let anchor = icon_at(18, 1000);
        assert_eq!(taskbar_edge(anchor, MON, work), Edge::Left);
        let (x, y) = beside_tray_icon(anchor, (W, H), MON, work, 8);
        assert_eq!(x, 60 + 8);
        // Centred on the icon would run off the bottom: pushed up inside the work area.
        assert_eq!(y, 1080 - H - 8);
    }

    #[test]
    fn right_taskbar_puts_the_pocket_to_its_left() {
        let work = Rect::new(0, 0, 1860, 1080);
        let anchor = icon_at(1878, 540);
        assert_eq!(taskbar_edge(anchor, MON, work), Edge::Right);
        let (x, y) = beside_tray_icon(anchor, (W, H), MON, work, 8);
        assert_eq!(x, 1860 - W - 8);
        assert_eq!(y, 552 - H / 2);
    }

    #[test]
    fn an_auto_hidden_taskbar_uses_the_nearest_edge() {
        // Work area equals the monitor, so the icon's own position decides.
        let anchor = icon_at(1700, 1056);
        assert_eq!(taskbar_edge(anchor, MON, MON), Edge::Bottom);
        assert_eq!(taskbar_edge(icon_at(1700, 2), MON, MON), Edge::Top);
        assert_eq!(taskbar_edge(icon_at(2, 500), MON, MON), Edge::Left);
        assert_eq!(taskbar_edge(icon_at(1890, 500), MON, MON), Edge::Right);
    }

    #[test]
    fn a_second_monitor_to_the_left_with_negative_coordinates() {
        // Primary on the right at (0,0); the secondary is at x = -2560 with its own taskbar.
        let mon = Rect::new(-2560, 0, 2560, 1440);
        let work = Rect::new(-2560, 0, 2560, 1392);
        let anchor = Rect::new(-200, 1404, 24, 24);
        let (x, y) = beside_tray_icon(anchor, (W, H), mon, work, 8);
        assert_eq!(y, 1392 - H - 8);
        assert!(x >= mon.x && x + W <= mon.right());
    }

    #[test]
    fn high_dpi_sizes_scale_the_gap_and_the_window() {
        // 200% scale: everything is doubled, the window is 720x1120 physical.
        let mon = Rect::new(0, 0, 3840, 2160);
        let work = Rect::new(0, 0, 3840, 2064);
        let anchor = Rect::new(3400, 2088, 48, 48);
        let (x, y) = beside_tray_icon(anchor, (720, 1120), mon, work, 16);
        assert_eq!(y, 2064 - 1120 - 16);
        assert_eq!(x, 3424 - 360);
    }

    #[test]
    fn a_window_larger_than_the_work_area_is_pinned_to_its_corner() {
        let work = Rect::new(0, 0, 300, 400);
        let (x, y) = beside_tray_icon(
            Rect::new(250, 380, 24, 24),
            (W, H),
            Rect::new(0, 0, 300, 448),
            work,
            8,
        );
        assert_eq!((x, y), (8, 8));
    }

    #[test]
    fn the_pointer_fallback_centres_on_the_pointer_and_stays_inside() {
        let work = Rect::new(0, 0, 1920, 1032);
        assert_eq!(around_pointer((960, 500), (W, H), work, 8), (780, 220));
        // Pointer in the bottom right corner.
        assert_eq!(
            around_pointer((1919, 1031), (W, H), work, 8),
            (1920 - W - 8, 1032 - H - 8)
        );
        // Pointer at the top left.
        assert_eq!(around_pointer((0, 0), (W, H), work, 8), (8, 8));
    }

    #[test]
    fn an_empty_icon_rect_is_not_usable() {
        assert!(!usable(Rect::new(0, 0, 0, 0)));
        assert!(usable(icon_at(10, 10)));
        assert!(Rect::new(0, 0, 10, 10).contains(5, 5));
        assert!(!Rect::new(0, 0, 10, 10).contains(10, 5));
    }
}
