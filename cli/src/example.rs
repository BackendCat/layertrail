// Small ustar records with fixed names, modes and timestamps. All payloads
// are invented here. These bytes go through the same reader as any save.
use crate::image::hash;

fn entry(out: &mut Vec<u8>, path: &str, body: &[u8]) {
    let mut h = [0u8; 512];
    h[..path.len()].copy_from_slice(path.as_bytes());
    h[100..124].copy_from_slice(b"0000644\00000000\00000000\0");
    h[124..135].copy_from_slice(format!("{:011o}", body.len()).as_bytes());
    h[136..147].fill(b'0');
    h[148..156].fill(b' ');
    h[156] = b'0';
    h[257..265].copy_from_slice(b"ustar\x0000");
    let mut sum = 0usize;
    for &b in &h { sum += b as usize; }
    h[148..154].copy_from_slice(format!("{:06o}", sum).as_bytes());
    h[154] = 0;
    out.extend_from_slice(&h);
    out.extend_from_slice(body);
    out.resize((out.len() + 511) / 512 * 512, 0);
}

pub fn archive() -> Vec<u8> {
    let mut base = Vec::new();
    entry(&mut base, "app/.env", b"MODE=demo\n");
    entry(&mut base, "app/config.json", b"{\"password\":\"made up\"}\n");
    base.resize(base.len() + 1024, 0);
    let mut upper = Vec::new();
    entry(&mut upper, "app/.wh..env", b"");
    entry(&mut upper, "app/config.json", b"{}\n");
    upper.resize(upper.len() + 1024, 0);
    let config = format!(
        r#"{{"architecture":"amd64","os":"linux","rootfs":{{"type":"layers","diff_ids":["sha256:{}","sha256:{}"]}},"history":[{{"created_by":"COPY . /app"}},{{"created_by":"RUN rm /app/.env && echo {{}} > /app/config.json"}}]}}"#,
        hash(&base), hash(&upper));
    let name = format!("{}.json", hash(config.as_bytes()));
    let manifest = format!(r#"[{{"Config":"{}","Layers":["base/layer.tar","upper/layer.tar"]}}]"#, name);
    let mut out = Vec::new();
    entry(&mut out, "base/layer.tar", &base);
    entry(&mut out, "upper/layer.tar", &upper);
    entry(&mut out, &name, config.as_bytes());
    entry(&mut out, "manifest.json", manifest.as_bytes());
    out.resize(out.len() + 1024, 0);
    out
}
