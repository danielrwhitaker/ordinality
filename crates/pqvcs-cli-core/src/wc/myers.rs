//! Zero-panic linear-space bidirectional Myers line matcher (1986, Section 4b).
//!
//! Shared by 3-way text merge (`wc::merge`) and line-level diff / annotate /
//! diffstat (`commands::file_diff`, `commands::file`, `commands::log`,
//! `commands::agent`). Uses O(N + M) working memory with no quadratic edit
//! trace allocation.

use std::collections::HashSet;

/// Maximum half-edit-distance explored by the Myers middle-snake search on a
/// single subproblem before falling back to prefix/suffix matching.
/// Keeps worst-case runtime and working memory strictly bounded on huge,
/// completely unrelated files.
const MAX_EDIT_DISTANCE: usize = 4_096;

/// Appends `(a_start, b_start, len)` matching runs in strictly ascending order
/// using common prefix/suffix trimming, non-shared line filtering, and Myers'
/// linear-space divide-and-conquer algorithm.
pub fn collect_matches(
    a: &[&[u8]],
    a_lo: usize,
    a_hi: usize,
    b: &[&[u8]],
    b_lo: usize,
    b_hi: usize,
    out: &mut Vec<(usize, usize, usize)>,
) {
    let mut a_start = a_lo;
    let mut a_end = a_hi;
    let mut b_start = b_lo;
    let mut b_end = b_hi;

    // Trim common prefix.
    let prefix_a = a_start;
    let prefix_b = b_start;
    while a_start < a_end && b_start < b_end && a.get(a_start) == b.get(b_start) {
        a_start = a_start.saturating_add(1);
        b_start = b_start.saturating_add(1);
    }
    let prefix_len = a_start.saturating_sub(prefix_a);
    if prefix_len > 0 {
        push_match(out, prefix_a, prefix_b, prefix_len);
    }

    // Trim common suffix.
    let mut suffix_len = 0usize;
    while a_end > a_start
        && b_end > b_start
        && a.get(a_end.saturating_sub(1)) == b.get(b_end.saturating_sub(1))
    {
        a_end = a_end.saturating_sub(1);
        b_end = b_end.saturating_sub(1);
        suffix_len = suffix_len.saturating_add(1);
    }

    let a_mid = a.get(a_start..a_end).unwrap_or(&[]);
    let b_mid = b.get(b_start..b_end).unwrap_or(&[]);
    if !a_mid.is_empty() && !b_mid.is_empty() {
        let b_set: HashSet<&[u8]> = b_mid.iter().copied().collect();
        let mut a_filtered: Vec<&[u8]> = Vec::new();
        let mut a_indices: Vec<usize> = Vec::new();
        for (offset, &line) in a_mid.iter().enumerate() {
            if b_set.contains(line) {
                a_filtered.push(line);
                a_indices.push(a_start.saturating_add(offset));
            }
        }

        if !a_filtered.is_empty() {
            let a_set: HashSet<&[u8]> = a_filtered.iter().copied().collect();
            let mut b_filtered: Vec<&[u8]> = Vec::new();
            let mut b_indices: Vec<usize> = Vec::new();
            for (offset, &line) in b_mid.iter().enumerate() {
                if a_set.contains(line) {
                    b_filtered.push(line);
                    b_indices.push(b_start.saturating_add(offset));
                }
            }

            if !b_filtered.is_empty() {
                let mut filtered_runs = Vec::new();
                collect_matches_raw(
                    &a_filtered,
                    0,
                    a_filtered.len(),
                    &b_filtered,
                    0,
                    b_filtered.len(),
                    &mut filtered_runs,
                );
                for (fa_start, fb_start, len) in filtered_runs {
                    for offset in 0..len {
                        if let (Some(&orig_a), Some(&orig_b)) = (
                            a_indices.get(fa_start.saturating_add(offset)),
                            b_indices.get(fb_start.saturating_add(offset)),
                        ) {
                            push_match(out, orig_a, orig_b, 1);
                        }
                    }
                }
            }
        }
    }

    if suffix_len > 0 {
        push_match(out, a_end, b_end, suffix_len);
    }
}

fn collect_matches_raw(
    a: &[&[u8]],
    a_lo: usize,
    a_hi: usize,
    b: &[&[u8]],
    b_lo: usize,
    b_hi: usize,
    out: &mut Vec<(usize, usize, usize)>,
) {
    let mut a_start = a_lo;
    let mut a_end = a_hi;
    let mut b_start = b_lo;
    let mut b_end = b_hi;

    // Trim common prefix.
    let prefix_a = a_start;
    let prefix_b = b_start;
    while a_start < a_end && b_start < b_end && a.get(a_start) == b.get(b_start) {
        a_start = a_start.saturating_add(1);
        b_start = b_start.saturating_add(1);
    }
    let prefix_len = a_start.saturating_sub(prefix_a);
    if prefix_len > 0 {
        push_match(out, prefix_a, prefix_b, prefix_len);
    }

    // Trim common suffix.
    let mut suffix_len = 0usize;
    while a_end > a_start
        && b_end > b_start
        && a.get(a_end.saturating_sub(1)) == b.get(b_end.saturating_sub(1))
    {
        a_end = a_end.saturating_sub(1);
        b_end = b_end.saturating_sub(1);
        suffix_len = suffix_len.saturating_add(1);
    }

    let n = a_end.saturating_sub(a_start);
    let m = b_end.saturating_sub(b_start);
    if n > 0
        && m > 0
        && let Some(snake) = find_middle_snake(
            a.get(a_start..a_end).unwrap_or(&[]),
            b.get(b_start..b_end).unwrap_or(&[]),
        )
    {
        let mid_a_start = a_start.saturating_add(snake.x);
        let mid_b_start = b_start.saturating_add(snake.y);
        let mid_a_end = a_start.saturating_add(snake.u);
        let mid_b_end = b_start.saturating_add(snake.v);

        if snake.x > 0 && snake.y > 0 {
            collect_matches_raw(a, a_start, mid_a_start, b, b_start, mid_b_start, out);
        }
        let snake_len = snake.u.saturating_sub(snake.x);
        if snake_len > 0 {
            push_match(out, mid_a_start, mid_b_start, snake_len);
        }
        if snake.u < n && snake.v < m {
            collect_matches_raw(a, mid_a_end, a_end, b, mid_b_end, b_end, out);
        }
    }

    if suffix_len > 0 {
        push_match(out, a_end, b_end, suffix_len);
    }
}

fn push_match(out: &mut Vec<(usize, usize, usize)>, a: usize, b: usize, len: usize) {
    if let Some((last_a, last_b, last_len)) = out.last_mut()
        && last_a.saturating_add(*last_len) == a
        && last_b.saturating_add(*last_len) == b
    {
        *last_len = last_len.saturating_add(len);
        return;
    }
    out.push((a, b, len));
}

#[derive(Debug, Clone, Copy)]
struct MiddleSnake {
    x: usize,
    y: usize,
    u: usize,
    v: usize,
}

/// Finds a middle snake of an optimal edit script between `a` and `b` using
/// Eugene Myers' linear-space bidirectional algorithm (1986, Section 4b).
///
/// Returns `None` if no edit script exists within [`MAX_EDIT_DISTANCE`], in
/// which case the caller treats the remaining subproblem as a single
/// replacement hunk.
fn find_middle_snake(a: &[&[u8]], b: &[&[u8]]) -> Option<MiddleSnake> {
    let n = a.len();
    let m = b.len();
    let total = n.checked_add(m)?;
    let max_d = total.saturating_add(1).checked_div(2)?;
    if max_d > MAX_EDIT_DISTANCE {
        return None;
    }

    let n_i = isize::try_from(n).ok()?;
    let m_i = isize::try_from(m).ok()?;
    let delta = n_i.checked_sub(m_i)?;
    let delta_is_odd = delta.rem_euclid(2) != 0;

    let offset = isize::try_from(max_d).ok()?;
    let v_len = max_d.checked_mul(2)?.checked_add(3)?;
    let mut vf = vec![0isize; v_len];
    let mut vb = vec![0isize; v_len];

    let idx = |k: isize| -> Option<usize> {
        usize::try_from(k.checked_add(offset)?.checked_add(1)?).ok()
    };

    if let Some(slot) = idx(1).and_then(|i| vf.get_mut(i)) {
        *slot = 0;
    }
    if let Some(slot) = idx(1).and_then(|i| vb.get_mut(i)) {
        *slot = 0;
    }

    for d in 0..=max_d {
        let d_i = isize::try_from(d).ok()?;

        // Forward pass.
        let mut k = d_i.checked_neg()?;
        while k <= d_i {
            let x_start = if k == d_i.checked_neg()?
                || (k != d_i
                    && idx(k.checked_sub(1)?).and_then(|i| vf.get(i).copied())
                        < idx(k.checked_add(1)?).and_then(|i| vf.get(i).copied()))
            {
                idx(k.checked_add(1)?).and_then(|i| vf.get(i).copied())?
            } else {
                idx(k.checked_sub(1)?)
                    .and_then(|i| vf.get(i).copied())?
                    .checked_add(1)?
            };
            let y_start = x_start.checked_sub(k)?;
            let mut x = x_start;
            let mut y = y_start;

            while x < n_i && y < m_i {
                let xu = usize::try_from(x).ok()?;
                let yu = usize::try_from(y).ok()?;
                if a.get(xu) == b.get(yu) {
                    x = x.checked_add(1)?;
                    y = y.checked_add(1)?;
                } else {
                    break;
                }
            }

            if let Some(slot) = idx(k).and_then(|i| vf.get_mut(i)) {
                *slot = x;
            }

            if delta_is_odd {
                let rev_k = delta.checked_sub(k)?;
                let bound = d_i.checked_sub(1)?;
                if rev_k >= bound.checked_neg()? && rev_k <= bound {
                    let rev_x = idx(rev_k).and_then(|i| vb.get(i).copied())?;
                    if x.checked_add(rev_x)? >= n_i {
                        let snake_x = usize::try_from(x_start.clamp(0, n_i)).ok()?;
                        let snake_y = usize::try_from(y_start.clamp(0, m_i)).ok()?;
                        let snake_u = usize::try_from(x.clamp(0, n_i)).ok()?;
                        let snake_v = usize::try_from(y.clamp(0, m_i)).ok()?;
                        return Some(MiddleSnake {
                            x: snake_x,
                            y: snake_y,
                            u: snake_u,
                            v: snake_v,
                        });
                    }
                }
            }

            k = k.checked_add(2)?;
        }

        // Reverse pass.
        let mut k = d_i.checked_neg()?;
        while k <= d_i {
            let x_start = if k == d_i.checked_neg()?
                || (k != d_i
                    && idx(k.checked_sub(1)?).and_then(|i| vb.get(i).copied())
                        < idx(k.checked_add(1)?).and_then(|i| vb.get(i).copied()))
            {
                idx(k.checked_add(1)?).and_then(|i| vb.get(i).copied())?
            } else {
                idx(k.checked_sub(1)?)
                    .and_then(|i| vb.get(i).copied())?
                    .checked_add(1)?
            };
            let y_start = x_start.checked_sub(k)?;
            let mut x = x_start;
            let mut y = y_start;

            while x < n_i && y < m_i {
                let ax = usize::try_from(n_i.checked_sub(1)?.checked_sub(x)?).ok()?;
                let by = usize::try_from(m_i.checked_sub(1)?.checked_sub(y)?).ok()?;
                if a.get(ax) == b.get(by) {
                    x = x.checked_add(1)?;
                    y = y.checked_add(1)?;
                } else {
                    break;
                }
            }

            if let Some(slot) = idx(k).and_then(|i| vb.get_mut(i)) {
                *slot = x;
            }

            if !delta_is_odd {
                let fwd_k = delta.checked_sub(k)?;
                if fwd_k >= d_i.checked_neg()? && fwd_k <= d_i {
                    let fwd_x = idx(fwd_k).and_then(|i| vf.get(i).copied())?;
                    if fwd_x.checked_add(x)? >= n_i {
                        let snake_x = usize::try_from(n_i.checked_sub(x)?.clamp(0, n_i)).ok()?;
                        let snake_y = usize::try_from(m_i.checked_sub(y)?.clamp(0, m_i)).ok()?;
                        let snake_u =
                            usize::try_from(n_i.checked_sub(x_start)?.clamp(0, n_i)).ok()?;
                        let snake_v =
                            usize::try_from(m_i.checked_sub(y_start)?.clamp(0, m_i)).ok()?;
                        return Some(MiddleSnake {
                            x: snake_x,
                            y: snake_y,
                            u: snake_u,
                            v: snake_v,
                        });
                    }
                }
            }

            k = k.checked_add(2)?;
        }
    }

    None
}
