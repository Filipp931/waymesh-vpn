//! Generated locally and never sent to any external service.
#[allow(dead_code)]
pub fn synthetic(now: u64) -> waymesh_geo::GeoRu {
    synthetic_count(now, 2048)
}

pub fn synthetic_count(now: u64, count: usize) -> waymesh_geo::GeoRu {
    let serial = now - (now + 3601) % 86400;
    let width = if count == 2048 { 16_384 } else { 4096 };
    let mut bytes = b"WGR1".to_vec();
    bytes.extend_from_slice(&serial.to_be_bytes());
    bytes.extend_from_slice(&now.to_be_bytes());
    bytes.extend_from_slice(&[42; 32]);
    for i in 0..count as u32 {
        let start = 0x20000000 + i * 32_768;
        bytes.extend_from_slice(&start.to_be_bytes());
        bytes.extend_from_slice(&(start + width - 1).to_be_bytes());
    }
    waymesh_geo::GeoRu::decode(&bytes).unwrap()
}
