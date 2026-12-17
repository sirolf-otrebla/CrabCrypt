use std::env;
use std::fmt::Write as _;
use std::fs;
use std::io::Write as _;
use std::path::PathBuf;
use std::process::Stdio;

const HEADERS: &str = "
#include <stddef.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/socketvar.h>
#include <netinet/in.h>
#include <netinet/ip6.h>
#include <netinet/tcp.h>
#include <netinet/tcp_var.h>
#include <netinet/tcp_fsm.h>
#include <netinet/in_pcb.h>
";

// The SDK's TCP records are packed and contain unions. Only these wire fields are read.
const FIELDS: &[(&str, &str, usize)] = &[
    ("STATE", "t_state", 4),
    ("FAMILY", "xt_inpcb.xi_socket.xso_family", 4),
    ("UID", "xt_inpcb.xi_socket.so_uid", 4),
    ("LOCAL_ADDRESS", "xt_inpcb.inp_laddr.s_addr", 4),
    ("REMOTE_ADDRESS", "xt_inpcb.inp_faddr.s_addr", 4),
    ("LOCAL_PORT", "xt_inpcb.inp_lport", 2),
    ("REMOTE_PORT", "xt_inpcb.inp_fport", 2),
];

pub fn generate() {
    let mut declarations = HEADERS.to_owned();
    declarations.push_str(
        "typedef struct xtcpcb64 tcp_record;\n\
         _Static_assert(offsetof(tcp_record, xt_len) == 0 && sizeof(((tcp_record*)0)->xt_len) == 4, \"xt_len\");\n\
         const unsigned int TCP_RECORD_SIZE = sizeof(tcp_record);\n\
         const unsigned int TCP_ESTABLISHED = TCPS_ESTABLISHED;\n",
    );
    for &(name, field, width) in FIELDS {
        writeln!(
            declarations,
            "_Static_assert(sizeof(((tcp_record*)0)->{field}) == {width}, \"{field}\");"
        )
        .unwrap();
        writeln!(
            declarations,
            "const unsigned int TCP_{name} = offsetof(tcp_record, {field});"
        )
        .unwrap();
    }

    // Emit target constants without linking C code or executing a target binary.
    let mut clang = cc::Build::new()
        .get_compiler()
        .to_command()
        .args(["-x", "c", "-S", "-emit-llvm", "-o", "-", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("start the macOS SDK compiler");
    clang
        .stdin
        .take()
        .unwrap()
        .write_all(declarations.as_bytes())
        .unwrap();
    let output = clang
        .wait_with_output()
        .expect("read the macOS SDK TCP layout");
    assert!(
        output.status.success(),
        "could not derive TCP record layout from the macOS SDK"
    );
    let ir = String::from_utf8(output.stdout).unwrap();
    let mut rust = String::new();
    for name in ["RECORD_SIZE", "ESTABLISHED"]
        .into_iter()
        .chain(FIELDS.iter().map(|f| f.0))
    {
        let symbol = format!("@TCP_{name} =");
        let value: u32 = ir
            .lines()
            .find_map(|line| {
                let declaration = line.strip_prefix(&symbol)?;
                let (_, number) = declaration.split_once("constant i32 ")?;
                number.split(',').next()?.trim().parse().ok()
            })
            .unwrap_or_else(|| panic!("missing SDK TCP constant {name}"));
        let ty = if name == "ESTABLISHED" {
            "i32"
        } else {
            "usize"
        };
        writeln!(rust, "pub(super) const {name}: {ty} = {value};").unwrap();
    }
    fs::write(
        PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("darwin_tcp.rs"),
        rust,
    )
    .unwrap();
}
