//! Known-answer tests for the encoding and crypto modules.
use forge_core::{run, Output, Params};
use forge_wasm::find;

fn go(id: &str, input: &[u8], params: &[(&str, &str)]) -> Result<Output, String> {
    let p: Params = params.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
    run(find(id).unwrap(), input, &p)
}
fn data(id: &str, input: &[u8], params: &[(&str, &str)]) -> Vec<u8> {
    go(id, input, params).unwrap().data.unwrap()
}

#[test]
fn every_format_round_trips() {
    for format in ["base64", "base64url", "base32", "hex", "binary", "url", "html", "unicode-escape"] {
        for sample in ["", "f", "fo", "flag{a&b <c>} é 😀 100%"] {
            let enc = data("convert", sample.as_bytes(), &[("format", format), ("direction", "encode")]);
            assert_eq!(data("convert", &enc, &[("format", format)]), sample.as_bytes(), "{format} {sample}");
        }
    }
    assert_eq!(data("convert", b"MZXW6===", &[("format", "base32")]), b"foo");
    assert_eq!(data("convert", b"... --- ... / .-", &[("format", "morse")]), b"SOS A");
    assert_eq!(data("convert", "%é & &#65;".as_bytes(), &[("format", "html")]), "%é & A".as_bytes());
    assert!(go("convert", "é".as_bytes(), &[("format", "hex")]).is_err());
}

#[test]
fn auto_decode_layers_and_gzip() {
    // flag{layers} -> gzip -> base64 -> hex
    let input = include_bytes!("layers.txt");
    let o = go("auto-decode", input, &[]).unwrap();
    assert_eq!(o.report[0].value, "hex → base64 → gzip");
    assert_eq!(o.report[1].value, "flag{layers}");
}

#[test]
fn jwt_claims() {
    let o = go("jwt", b"eyJhbGciOiJub25lIn0.eyJ1c2VyIjoiYWRtaW4ifQ.", &[]).unwrap();
    assert_eq!(o.report[0].value, "none");
    assert!(o.text.unwrap().contains("admin"));
}

#[test]
fn classic_ciphers() {
    assert_eq!(data("caesar", b"synt{uryyb jbeyq guvf vf n grfg}", &[]), b"flag{hello world this is a test}");
    assert_eq!(data("caesar", b"synt{uv}", &[]), b"flag{hi}");
    assert_eq!(data("rot47", b"7=28", &[]), b"flag");
    assert_eq!(data("atbash", b"uozt", &[]), b"flag");
    assert_eq!(data("vigenere", b"LXFOPVEFRNHR", &[("key", "lemon")]), b"ATTACKATDAWN");
    assert_eq!(data("affine", b"IHHWVC SWFRCP", &[]), b"AFFINE CIPHER");
    assert_eq!(data("rail-fence", b"WECRLTEERDSOEEFEAOCAIVDEN", &[]), b"WEAREDISCOVEREDFLEEATONCE");
    assert_eq!(data("columnar", b"EVLNACDTESEAROFODEECWIREE", &[("key", "zebras")]), b"WEAREDISCOVEREDFLEEATONCE");
    for id in ["rail-fence", "columnar"] {
        let enc = data(id, b"flag{round_trip}", &[("key", "key"), ("direction", "encrypt")]);
        assert_eq!(data(id, &enc, &[("key", "key")]), b"flag{round_trip}");
    }
    assert_eq!(data("bacon", b"AABBB AABAA ABABB ABABB ABBBA", &[]), b"HELLO");
    assert_eq!(data("polybius", b"23 15 31 31 34", &[]), b"HELLO");
    assert!(go("affine", b"x", &[("a", "13")]).is_err());
    assert!(go("rail-fence", b"x", &[("rails", "999999999")]).is_ok());
}

const ENGLISH: &str = "The lighthouse keeper walked along the narrow path every evening before the sun \
disappeared behind the western hills. He carried a small lantern and a notebook in which he recorded the \
weather, the height of the waves, and the names of the ships that passed the harbour. Nobody had asked him \
to keep these records, but he believed that someday somebody would want to know what had happened there. \
When the storm arrived in November, his careful notes helped the villagers understand which boats were \
still at sea and where they should begin searching for the missing fishermen. After that winter the whole \
town treated him with a quiet respect that he had never expected to receive from anyone.";

#[test]
fn substitution_solver_and_xor() {
    let key = b"qwertyuiopasdfghjklzxcvbnm";
    let cipher: Vec<u8> = ENGLISH.bytes().map(|b| if b.is_ascii_alphabetic() {
        let c = key[(b.to_ascii_lowercase() - b'a') as usize];
        if b.is_ascii_uppercase() { c.to_ascii_uppercase() } else { c }
    } else { b }).collect();
    let solved = data("substitution-solve", &cipher, &[]);
    let right = solved.iter().zip(ENGLISH.bytes()).filter(|(a, b)| **a == *b).count();
    assert!(right * 100 / ENGLISH.len() >= 95, "{}", String::from_utf8_lossy(&solved));

    let one = data("xor", ENGLISH.as_bytes(), &[("key", "5a"), ("keyType", "hex")]);
    assert_eq!(data("xor-single", &one, &[]), ENGLISH.as_bytes());
    let many = data("xor", ENGLISH.as_bytes(), &[("key", "s3cret")]);
    assert_eq!(data("xor-repeating", &many, &[]), ENGLISH.as_bytes());
    let flag = data("xor", b"flag{known_plaintext_attack}", &[("key", "k3y")]);
    assert_eq!(data("xor-known", &flag, &[]), b"flag{known_plaintext_attack}");
}

#[test]
fn aes_nist_vectors() {
    // NIST SP 800-38A, first block.
    let key = "2b7e151628aed2a6abf7158809cf4f3c";
    let plain = [0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a];
    let ecb = data("convert", b"3ad77bb40d7a3660a89ecaf32466ef97", &[("format", "hex")]);
    assert_eq!(data("aes-decrypt", &ecb, &[("key", key), ("mode", "ecb"), ("padding", "none")]), plain);
    let cbc = data("convert", b"7649abac8119b246cee98e9b12e9197d", &[("format", "hex")]);
    let p = [("key", key), ("iv", "000102030405060708090a0b0c0d0e0f"), ("padding", "none")];
    assert_eq!(data("aes-decrypt", &cbc, &p), plain);
    assert!(go("aes-decrypt", &cbc, &[("key", "00")]).is_err());
}

#[test]
fn rsa_attacks() {
    for case in include_str!("rsa.txt").split("---") {
        let o = go("rsa", case.as_bytes(), &[]).unwrap();
        let method = case.trim().lines().next().unwrap().trim_start_matches("# ");
        assert_eq!(o.data.unwrap(), b"flag{rsa}", "{method}");
        assert!(o.report[0].value.starts_with(method), "{method}: {}", o.report[0].value);
    }
    assert!(go("rsa", b"n=0\nc=1", &[]).is_err());
    assert!(go("rsa", b"n=15\nc=1\np=0", &[]).is_err());
}

#[test]
fn hashes_and_cracking() {
    let o = go("hashes", b"abc", &[]).unwrap();
    assert_eq!(o.report[0].value, "900150983cd24fb0d6963f7d28e17f72");
    assert_eq!(o.report[1].value, "a9993e364706816aba3e25717850c26c9cd0d89d");
    let p = [("hash", "5f4dcc3b5aa765d61d8327deb882cf99")];
    assert_eq!(data("hash-crack", b"admin\r\npassword", &p), b"password");
    assert_eq!(data("hash-crack", b"admin\npassword\n", &[p[0], ("limit", "1")]), b"");
}
