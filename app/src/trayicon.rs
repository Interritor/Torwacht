//! Infobereich-Symbol: Schild in der Farbe des Modus, Punkt bei offenen Nachfragen.

use torwacht_core::Mode;

pub const SIZE: u32 = 32;

pub fn color(mode: Option<Mode>) -> [u8; 3] {
    match mode {
        Some(Mode::Ask) => [56, 189, 248],
        Some(Mode::AllowMost) => [52, 211, 153],
        Some(Mode::Learn) => [167, 139, 250],
        Some(Mode::Lockdown) => [248, 113, 113],
        Some(Mode::Off) => [148, 163, 184],
        None => [100, 108, 125],
    }
}

/// Abstand eines Punkts zur Schild-Kontur (negativ = innen). Koordinaten 0..1.
fn shield(x: f32, y: f32) -> f32 {
    // Oben gerade mit runden Ecken, unten zur Spitze zulaufend
    let cx = x - 0.5;
    let top = 0.1 - y;
    let half_w = if y < 0.55 { 0.38 } else { 0.38 * (1.0 - (y - 0.55) / 0.40).max(0.0).powf(0.8) };
    let side = cx.abs() - half_w;
    let bottom = y - 0.95;
    top.max(side).max(bottom)
}

pub fn render(mode: Option<Mode>, pending: bool) -> Vec<u8> {
    let s = SIZE as usize;
    let mut px = vec![0u8; s * s * 4];
    let c = color(mode);
    for yy in 0..s {
        for xx in 0..s {
            let mut cover = 0.0;
            let mut inner = 0.0;
            // 4×4 Unterabtastung für weiche Kanten
            for sy in 0..4 {
                for sx in 0..4 {
                    let x = (xx as f32 + (sx as f32 + 0.5) / 4.0) / s as f32;
                    let y = (yy as f32 + (sy as f32 + 0.5) / 4.0) / s as f32;
                    let d = shield(x, y);
                    if d <= 0.0 {
                        cover += 1.0 / 16.0;
                        if d <= -0.07 {
                            inner += 1.0 / 16.0;
                        }
                    }
                }
            }
            let i = (yy * s + xx) * 4;
            // Rand hell, Innenfläche in Modusfarbe mit leichtem Verlauf
            let shade = 1.0 - 0.25 * (yy as f32 / s as f32);
            let fill = [c[0] as f32 * shade, c[1] as f32 * shade, c[2] as f32 * shade];
            let edge = [235.0, 240.0, 250.0];
            for k in 0..3 {
                let v = if cover > 0.0 { (fill[k] * inner + edge[k] * (cover - inner)) / cover } else { 0.0 };
                px[i + k] = v.round().clamp(0.0, 255.0) as u8;
            }
            px[i + 3] = (cover * 255.0).round() as u8;
        }
    }
    if pending {
        // Orangefarbener Punkt oben rechts
        let (cx, cy, r) = (25.0f32, 7.0f32, 6.0f32);
        for yy in 0..s {
            for xx in 0..s {
                let d = ((xx as f32 + 0.5 - cx).powi(2) + (yy as f32 + 0.5 - cy).powi(2)).sqrt();
                let a = (r - d + 0.5).clamp(0.0, 1.0);
                let ring = (r + 1.5 - d + 0.5).clamp(0.0, 1.0);
                let i = (yy * s + xx) * 4;
                if ring > 0.0 && a == 0.0 {
                    // dunkler Ring zur Abgrenzung
                    for k in 0..3 {
                        px[i + k] = (px[i + k] as f32 * (1.0 - ring) + 20.0 * ring) as u8;
                    }
                    px[i + 3] = px[i + 3].max((ring * 255.0) as u8);
                }
                if a > 0.0 {
                    let o = [251.0, 146.0, 60.0];
                    for k in 0..3 {
                        px[i + k] = (px[i + k] as f32 * (1.0 - a) + o[k] * a) as u8;
                    }
                    px[i + 3] = px[i + 3].max((a * 255.0) as u8);
                }
            }
        }
    }
    px
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shield_has_shape_and_transparent_corners() {
        let px = render(Some(Mode::Ask), false);
        assert_eq!(px.len(), (SIZE * SIZE * 4) as usize);
        assert_eq!(px[3], 0, "Ecke oben links transparent");
        let center = ((16 * SIZE + 16) * 4) as usize;
        assert_eq!(px[center + 3], 255, "Mitte gefüllt");
        let bottom_corner = (((SIZE - 1) * SIZE + 1) * 4) as usize;
        assert_eq!(px[bottom_corner + 3], 0, "Spitze unten, Ecken frei");
    }

    #[test]
    fn pending_dot_is_orange() {
        let px = render(Some(Mode::Ask), true);
        let i = ((7 * SIZE + 25) * 4) as usize;
        assert_eq!(&px[i..i + 3], &[251, 146, 60]);
    }
}
