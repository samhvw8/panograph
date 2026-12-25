//! A function that reads a module-level variable is a caller that an edit of the variable breaks.

mod common;

use std::collections::BTreeSet;

use common::{index, reader_names, write_file};
use pano_storage::StackedGraph;
use tempfile::TempDir;

fn indexed(files: &[(&str, &str)]) -> StackedGraph {
    let dir = TempDir::new().expect("tempdir");
    for (path, text) in files {
        write_file(dir.path(), path, text);
    }
    index(dir.path())
}

fn names(list: &[&str]) -> BTreeSet<String> {
    list.iter().map(|s| (*s).to_owned()).collect()
}

#[test]
fn python_functions_that_read_a_module_variable_are_its_readers() {
    let graph = indexed(&[
        ("cfg.py", "SETTINGS = {'a': 1}\nconn = connect()\n"),
        (
            "app.py",
            "import logging
import cfg
from cfg import SETTINGS, conn as db

logger = logging.getLogger(__name__)
LOCAL_PREFIX = '/api'
total = 0
UNREAD = 1

def log_it():
    logger.info(SETTINGS['a'])

def query():
    return db.execute(cfg.SETTINGS)

def path(name):
    return f'{LOCAL_PREFIX}/{name}'

def bump():
    global total
    total += 1

class Service:
    def run(self):
        logger.debug('x')
        return [LOCAL_PREFIX for _ in range(3)]
",
        ),
    ]);
    let readers = |name| reader_names(&graph, "app.py", name);
    assert_eq!(readers("logger"), names(&["log_it", "Service::run"]));
    assert_eq!(readers("LOCAL_PREFIX"), names(&["path", "Service::run"]));
    assert_eq!(readers("total"), names(&["bump"]));
    assert_eq!(readers("UNREAD"), names(&[]));
    assert_eq!(reader_names(&graph, "cfg.py", "SETTINGS"), names(&["log_it", "query"]));
    assert_eq!(reader_names(&graph, "cfg.py", "conn"), names(&["query"]));
}

#[test]
fn a_local_name_a_comment_or_an_attribute_does_not_read_the_variable() {
    let graph = indexed(&[
        (
            "app.py",
            "limit = 5
def param(limit):
    return limit
def local():
    limit = 1
    return limit
def loop(xs):
    for limit in xs:
        print(limit)
def attribute(x):
    return x.limit
def keyword(f):
    return f(limit=1)
def text():
    # limit
    return 'limit'
",
        ),
        (
            "app.ts",
            "let count = 0;
export function param(count: number) { return count; }
export function local() { const count = 1; return count; }
export function destructured(o: any) { const { count } = o; return count; }
export function attribute(o: any) { return o.count; }
export function key() { return { count: 1 }; }
export function text() { /* count */ return 'count'; }
",
        ),
        (
            "app.go",
            "package main

var size = 5

type Box struct{ size int }

func param(size int) int { return size }

func local() int { size := 1; return size }

func field(b Box) int { return b.size }

func key() Box { return Box{size: 1} }

func text() string { return \"size\" }
",
        ),
    ]);
    assert_eq!(reader_names(&graph, "app.py", "limit"), names(&[]));
    assert_eq!(reader_names(&graph, "app.ts", "count"), names(&[]));
    assert_eq!(reader_names(&graph, "app.go", "size"), names(&[]));
}

#[test]
fn typescript_functions_that_read_a_module_variable_are_its_readers() {
    let graph = indexed(&[
        (
            "state.ts",
            "export const store = new Map<string, number>();
let count = 0;
export function run() { store.set('a', 1); count += 1; return count; }
export const arrow = () => `${count}`;
",
        ),
        (
            "use.ts",
            "import { store as cache } from './state';
import * as state from './state';
export function read() { return cache.get('a'); }
export function direct() { return state.store; }
",
        ),
    ]);
    assert_eq!(reader_names(&graph, "state.ts", "store"), names(&["run", "read", "direct"]));
    assert_eq!(reader_names(&graph, "state.ts", "count"), names(&["run", "arrow"]));
}

#[test]
fn go_functions_that_read_a_package_variable_are_its_readers() {
    let graph = indexed(&[
        ("go.mod", "module example.com/app\n\ngo 1.22\n"),
        ("main.go", "package main\n\nvar limit = 5\n\nfunc helper() int { return limit }\n"),
        ("other.go", "package main\n\nfunc twice() int { return limit * 2 }\n"),
        ("conf/conf.go", "package conf\n\nvar Max = 3\n"),
        (
            "sub/sub.go",
            "package sub\n\nimport \"example.com/app/conf\"\n\nfunc top() int { return conf.Max }\n",
        ),
        ("sub2/x.go", "package sub2\n\nfunc unrelated() int { return limit }\n"),
    ]);
    assert_eq!(reader_names(&graph, "main.go", "limit"), names(&["helper", "twice"]));
    assert_eq!(reader_names(&graph, "conf/conf.go", "Max"), names(&["top"]));
}
