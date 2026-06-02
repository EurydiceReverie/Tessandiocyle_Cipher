/// TessanDioCyle Cipher — Complete Security Analysis Suite
use tessandiocyle_cipher::{
    analysis, cryptanalysis, graph_analysis, graph_security, security_analysis, side_channel, Key,
};

fn main() {
    println!("TessanDioCyle Cipher — Complete Security Analysis");
    println!("=================================================\n");

    let key = Key::from_bytes(&[
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E,
        0x1F, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2A, 0x2B, 0x2C, 0x2D,
        0x2E, 0x2F, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3A, 0x3B, 0x3C,
        0x3D, 0x3E, 0x3F, 0x40,
    ]);

    println!("PART 1: Basic Cryptanalysis");
    println!("==========================\n");
    let basic_report = analysis::run_full_analysis(&key);
    basic_report.print_summary();

    println!("\n");

    println!("PART 2: Production Security Analysis");
    println!("====================================\n");
    let security_report = security_analysis::run_security_analysis(&key);
    security_report.print_summary();

    println!("\n");

    println!("PART 3: Side-Channel Resistance Analysis");
    println!("========================================\n");
    let side_channel_report = side_channel::run_side_channel_analysis(&key);
    side_channel_report.print_summary();

    println!("\n");

    println!("PART 4: Graph-Driven Cipher Analysis");
    println!("====================================\n");
    let graph_report = graph_analysis::run_graph_analysis(&key.bytes);
    graph_report.print_summary();

    println!("\n");

    println!("PART 5: Graph Cipher Formal Security Analysis");
    println!("==============================================\n");
    let graph_sec_report = graph_security::run_graph_security_analysis(&key.bytes);
    graph_sec_report.print_summary();

    println!("\n");

    println!("PART 6: Comprehensive Cryptanalysis");
    println!("===================================\n");
    let crypto_report = cryptanalysis::run_cryptanalysis(&key.bytes);
    crypto_report.print_summary();
}
