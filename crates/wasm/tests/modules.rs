//! Integration tests: every module through the registry and the shared contract.
use forge_core::{run, Output, Params};
use forge_wasm::{find, registry};

fn go(id: &str, input: &[u8], params: &[(&str, &str)]) -> Result<Output, String> {
    let p: Params = params.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
    run(find(id).unwrap(), input, &p)
}
fn data(o: Output) -> String {
    String::from_utf8(o.data.unwrap()).unwrap()
}
/// Feeds input in tiny chunks to catch boundary bugs.
fn chunked(id: &str, input: &[u8], size: usize, params: &[(&str, &str)]) -> Output {
    let p: Params = params.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
    let mut s = find(id).unwrap().start(&p).unwrap();
    for c in input.chunks(size) {
        s.update(c).unwrap();
    }
    s.finish().unwrap()
}

#[test]
fn ids_are_unique_and_empty_input_is_safe() {
    let mut ids: Vec<_> = registry().map(|t| t.info().id).collect();
    for id in &ids {
        let _ = go(id, b"", &[]);
        let _ = go(id, b"\xff\x00{=%\\u&#;", &[]);
    }
    let n = ids.len();
    ids.sort();
    ids.dedup();
    assert_eq!(ids.len(), n);
}

#[test]
fn file_info_hash_and_types() {
    let o = go("file-info", b"abc", &[]).unwrap();
    assert_eq!(o.report[3].value, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    assert!(o.data.is_none());
    let mut tar = vec![0u8; 512];
    tar[257..262].copy_from_slice(b"ustar");
    assert_eq!(chunked("file-info", &tar, 7, &[]).report[1].value, "TAR archive");
}

#[test]
fn hex_view_offset_and_bad_params() {
    let text = go("hex-view", b"0123456789abcdefXYZ", &[("offset", "0x10"), ("length", "2")]).unwrap().text.unwrap();
    assert!(text.starts_with("00000010  58 59 "));
    assert!(text.trim_end().ends_with("XY"));
    assert!(go("hex-view", b"a", &[("offset", "-1")]).is_err());
    assert!(go("hex-view", b"a", &[("offset", "999999")]).is_ok());
}

#[test]
fn strings_across_chunks_and_encodings() {
    let input = "\0\0héllo wörld\x01ab\0tail".as_bytes();
    for size in 1..6 {
        assert_eq!(data(chunked("strings", input, size, &[])), "héllo wörld\ntail\n");
    }
    let le: Vec<u8> = "secret".encode_utf16().flat_map(u16::to_le_bytes).collect();
    let be: Vec<u8> = "secret".encode_utf16().flat_map(u16::to_be_bytes).collect();
    for shift in [vec![], vec![0x01]] {
        let input = [shift.clone(), le.clone()].concat();
        assert!(data(chunked("strings", &input, 3, &[("encoding", "utf-16le")])).contains("secret"));
    }
    assert!(data(go("strings", &be, &[("encoding", "utf-16be")]).unwrap()).contains("secret"));
    assert!(go("strings", b"x", &[("min", "0")]).is_err());
}

#[test]
fn flags_found_once_at_any_chunk_size() {
    let mut input = vec![b'x'; 500];
    input.extend_from_slice(b" body{color:red} picoCTF{a_b}\0flag{two} ");
    for size in [1, 3, 17, 233, 4096] {
        assert_eq!(data(chunked("flag-search", &input, size, &[])), "picoCTF{a_b}\nflag{two}\n", "{size}");
    }
    assert_eq!(data(go("flag-search", &input, &[("prefix", "PICOctf{")]).unwrap()), "picoCTF{a_b}\n");
    assert!(data(go("flag-search", &input, &[("prefix", "*")]).unwrap()).contains("body{color:red}"));
}

#[test]
fn output_chains_into_next_tool() {
    let decoded = go("base64-decode", b"eHggZmxhZ3th\nYmN9IHl5", &[]).unwrap().data.unwrap();
    assert_eq!(data(go("flag-search", &decoded, &[]).unwrap()), "flag{abc}\n");
    assert!(go("base64-decode", b"!!!", &[]).is_err());
}
