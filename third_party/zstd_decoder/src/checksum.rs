// Copyright 2026 olivetty (https://github.com/olivetty)
// SPDX-License-Identifier: MIT

//! XXH64 with seed 0, the content checksum of a frame.

use crate::bits::{le32, le64};

const P1: u64 = 0x9E37_79B1_85EB_CA87;
const P2: u64 = 0xC2B2_AE3D_27D4_EB4F;
const P3: u64 = 0x1656_67B1_9E37_79F9;
const P4: u64 = 0x85EB_CA77_C2B2_AE63;
const P5: u64 = 0x27D4_EB2F_1656_67C5;

fn xxh_round(acc: u64, lane: u64) -> u64 {
    acc.wrapping_add(lane.wrapping_mul(P2)).rotate_left(31).wrapping_mul(P1)
}

fn xxh_merge(acc: u64, v: u64) -> u64 {
    (acc ^ xxh_round(0, v)).wrapping_mul(P1).wrapping_add(P4)
}

// layertrail: carry the four lanes and the last incomplete stripe across blocks.
pub struct Checksum {
    lanes: [u64; 4],
    len: usize,
    tail: Vec<u8>,
}

impl Checksum {
    pub fn new() -> Self {
        Self { lanes: [P1.wrapping_add(P2), P2, 0, 0u64.wrapping_sub(P1)], len: 0, tail: Vec::new() }
    }

    pub fn update(&mut self, bytes: &[u8]) {
        self.len += bytes.len();
        self.tail.extend_from_slice(bytes);
        let mut i = 0;
        while self.tail.len() - i >= 32 {
            for k in 0..4 {
                self.lanes[k] = xxh_round(self.lanes[k], le64(&self.tail, i + k * 8));
            }
            i += 32;
        }
        let left = self.tail.len() - i;
        self.tail.copy_within(i.., 0);
        self.tail.truncate(left);
    }

    pub fn finish(&self) -> u64 {
        let d = &self.tail[..];
        let len = d.len();
        let mut i = 0;
        let mut h: u64;
        if self.len >= 32 {
            let [v1, v2, v3, v4] = self.lanes;
            h = v1
                .rotate_left(1)
                .wrapping_add(v2.rotate_left(7))
                .wrapping_add(v3.rotate_left(12))
                .wrapping_add(v4.rotate_left(18));
            h = xxh_merge(h, v1);
            h = xxh_merge(h, v2);
            h = xxh_merge(h, v3);
            h = xxh_merge(h, v4);
        } else {
            h = P5;
        }
        h = h.wrapping_add(self.len as u64);
        while len - i >= 8 {
            h ^= xxh_round(0, le64(d, i));
            h = h.rotate_left(27).wrapping_mul(P1).wrapping_add(P4);
            i += 8;
        }
        if len - i >= 4 {
            h ^= (le32(d, i) as u64).wrapping_mul(P1);
            h = h.rotate_left(23).wrapping_mul(P2).wrapping_add(P3);
            i += 4;
        }
        while i < len {
            h ^= (d[i] as u64).wrapping_mul(P5);
            h = h.rotate_left(11).wrapping_mul(P1);
            i += 1;
        }
        h ^= h >> 33;
        h = h.wrapping_mul(P2);
        h ^= h >> 29;
        h = h.wrapping_mul(P3);
        h ^= h >> 32;
        h
    }
}

pub fn xxh64(data: &[u8]) -> u64 {
    let mut sum = Checksum::new();
    sum.update(data);
    sum.finish()
}
