//! Gate G0: verify that the critical Phase 1 dependencies build and run.

#[test]
fn yara_x_compiles_and_matches_a_rule() {
    let mut compiler = yara_x::Compiler::new();
    compiler
        .add_source(r#"rule g0_test { strings: $a = "nethr-g0" condition: $a }"#)
        .expect("valid rule compiles");
    let rules = compiler.build();

    let mut scanner = yara_x::Scanner::new(&rules);
    let results = scanner.scan(b"prefix nethr-g0 suffix").expect("scan works");
    let matches: Vec<String> = results
        .matching_rules()
        .map(|rule| rule.identifier().to_string())
        .collect();

    assert_eq!(matches, vec!["g0_test".to_string()]);
}

#[test]
fn sqlite_bundled_opens_and_queries() {
    let conn = rusqlite::Connection::open_in_memory().expect("open in-memory database");
    conn.execute_batch("CREATE TABLE t(x INTEGER); INSERT INTO t VALUES (7);")
        .expect("schema and insert work");
    let value: i64 = conn
        .query_row("SELECT x FROM t", [], |row| row.get(0))
        .expect("select works");
    assert_eq!(value, 7);
}
