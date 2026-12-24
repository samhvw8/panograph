//! One fixture per synthesizer. Each test states every synthesized edge of the fixture, so an
//! edge that should not exist fails it as well.

mod common;

use std::collections::BTreeSet;
use std::path::Path;

use common::{index, write_file};
use pano_core::EdgeFlags;
use tempfile::TempDir;

/// `caller -> callee [synth_by]` for every synthesized call edge, read from the database.
fn synth_edges(root: &Path) -> BTreeSet<String> {
    let db = rusqlite::Connection::open(root.join(".panograph/panograph.db")).expect("db");
    let mut stmt = db
        .prepare(
            "SELECT s.qualified_name, d.qualified_name, m.synth_by, m.metadata_json, e.flags
             FROM edges e JOIN nodes s ON s.nid = e.src JOIN nodes d ON d.nid = e.dst
             JOIN edge_meta m ON m.meta_id = e.meta_id
             WHERE m.synth_by IS NOT NULL AND m.synth_by NOT LIKE 'pano-contracts:%'",
        )
        .expect("sql");
    stmt.query_map([], |r| {
        let (src, dst, by): (String, String, String) = (r.get(0)?, r.get(1)?, r.get(2)?);
        let (meta, flags): (String, u16) = (r.get(3)?, r.get(4)?);
        Ok((format!("{src} -> {dst} [{by}]"), by, meta, flags))
    })
    .expect("query")
    .map(|row| {
        let (text, by, meta, flags) = row.expect("row");
        let want = (EdgeFlags::SYNTHESIZED | EdgeFlags::DYNAMIC).bits();
        assert_eq!(flags & want, want, "{text}");
        assert!(meta.contains(&by), "the metadata names its synthesizer: {meta}");
        text
    })
    .collect()
}

fn check(files: &[(&str, &str)], want: &[&str]) {
    let dir = TempDir::new().expect("tempdir");
    for (path, text) in files {
        write_file(dir.path(), path, text);
    }
    index(dir.path());
    let want: BTreeSet<String> = want.iter().map(|w| (*w).to_owned()).collect();
    assert_eq!(synth_edges(dir.path()), want);
}

#[test]
fn event_listeners_run_when_the_same_emitter_emits() {
    check(
        &[
            (
                "src/bus.ts",
                "import { EventEmitter } from 'events';
export const bus = new EventEmitter();
export const other = new EventEmitter();
export function onSaved() {}
export function onOther() {}
bus.on('saved', onSaved);
other.on('saved', onOther);
export class Server extends EventEmitter {
  constructor() { super(); this.on('ready', this.onReady); }
  onReady() {}
  start() { this.emit('ready'); }
}
export class Client extends EventEmitter {
  connect() { this.emit('ready'); }
}
",
            ),
            (
                "src/user.ts",
                "import { bus } from './bus';
export function save() { bus.emit('saved'); }
export function send(socket: any) { socket.emit('saved'); }
export function never() { bus.emit('unknown'); }
",
            ),
            (
                "src/dom.ts",
                "function onResize() {}
export function listen() { window.addEventListener('app:resize', onResize); }
export function fire() { window.dispatchEvent(new CustomEvent('app:resize')); }
",
            ),
        ],
        &[
            "save -> onSaved [event-emitter]",
            "Server::start -> Server::onReady [event-emitter]",
            "fire -> onResize [event-emitter]",
        ],
    );
}

#[test]
fn event_names_alone_do_not_connect_two_emitters() {
    check(
        &[
            (
                "src/a.ts",
                "import { EventEmitter } from './events';
export function wire(e: EventEmitter, listener: () => void) { e.on('foo', listener); }
export function first() {
  const e = new EventEmitter();
  function onFirst() {}
  e.on('foo', onFirst);
  e.emit('foo');
}
export function second() {
  const e = new EventEmitter();
  function onSecond() {}
  e.on('foo', onSecond);
  e.emit('foo');
}
",
            ),
            (
                "src/b.ts",
                "import { EventEmitter } from './events';
export function third() {
  const e = new EventEmitter();
  e.emit('foo');
}
export class Tab { race() { const listener = () => {}; } }
",
            ),
            (
                "src/events.ts",
                "export class EventEmitter { on(n: string, f: unknown) {} emit(n: string) {} }\n",
            ),
        ],
        &[
            "first -> first::onFirst [event-emitter]",
            "second -> second::onSecond [event-emitter]",
        ],
    );
}

#[test]
fn python_and_go_emitters_work_the_same_way() {
    check(
        &[
            (
                "app.py",
                "bus = Emitter()

@bus.on('saved')
def on_saved():
    pass

def save():
    bus.emit('saved')
",
            ),
            ("go.mod", "module example.com/x\n\ngo 1.22\n"),
            (
                "bus.go",
                "package x

type Bus struct{}

func onSaved() {}

func Wire(b *Bus) { b.On(\"saved\", onSaved) }

func Save(b *Bus) { b.Emit(\"saved\") }
",
            ),
        ],
        &["save -> on_saved [event-emitter]", "Save -> onSaved [event-emitter]"],
    );
}

#[test]
fn go_function_fields_reach_the_functions_stored_in_them() {
    check(
        &[
            ("go.mod", "module example.com/x\n\ngo 1.22\n"),
            (
                "srv/server.go",
                "package srv

type Server struct {
	Handler func(string) error
	Name    string
}

type Other struct {
	Handler func(string) error
}

func (s *Server) Run() error { return s.Handler(\"x\") }

func (o *Other) Run() error { return o.Handler(\"x\") }
",
            ),
            (
                "main.go",
                "package main

import \"example.com/x/srv\"

type Deps struct{}

func (d *Deps) refresh(s string) error { return nil }

func hello(s string) error { return nil }

func build() *srv.Server { return &srv.Server{Handler: hello, Name: \"a\"} }

func wire(s *srv.Server, d *Deps) { s.Handler = d.refresh }

type hook struct{ fire func(int) }

func onFire(n int) {}

func trigger() { h := hook{fire: onFire}; h.fire(1) }
",
            ),
        ],
        &[
            "trigger -> onFire [go-func-field]",
            "Server::Run -> hello [go-func-field]",
            "Server::Run -> Deps::refresh [go-func-field]",
        ],
    );
}

#[test]
fn cpp_template_parameters_reach_the_classes_passed_for_them() {
    check(
        &[(
            "t.cpp",
            "class Foo { public: static void make(); void wipe(); };
void Foo::make() {}
void Foo::wipe() {}
class Bar { public: static void make(); void wipe(); };
void Bar::make() {}
void Bar::wipe() {}
template <typename T> class Box { public: void go(T& t) { T::make(); } };
template <typename U> void run(U& u) { u.wipe(); }
void use() { Box<Foo> b; Bar bar; run(bar); }
",
        )],
        &[
            "Box::go -> Foo::make [cpp-template-argument]",
            "run -> Bar::wipe [cpp-template-argument]",
        ],
    );
}

#[test]
fn gtest_type_lists_bind_type_param() {
    check(
        &[(
            "typed_test.cc",
            "class Foo { public: static void make(); };
void Foo::make() {}
class Bar { public: static void make(); };
void Bar::make() {}
template <typename T> class Suite {};
using Kinds = ::testing::Types<Foo, Bar>;
TYPED_TEST_SUITE(Suite, Kinds);
TYPED_TEST(Suite, Makes) { TypeParam::make(); }
",
        )],
        &[
            "TYPED_TEST -> Foo::make [cpp-template-argument]",
            "TYPED_TEST -> Bar::make [cpp-template-argument]",
        ],
    );
}

#[test]
fn untyped_parameters_take_the_class_that_every_caller_passes() {
    check(
        &[
            (
                "a.rb",
                "class OrderService
  def fulfil; end
end
class RefundService
  def fulfil; end
end
class Job
  def process(svc)
    svc.fulfil
  end
  def go
    process(OrderService.new)
  end
end
",
            ),
            (
                "a.py",
                "class Mailer:
    def deliver(self): pass

class Pager:
    def deliver(self): pass

def notify(channel):
    channel.deliver()

def main():
    notify(Mailer())

def mixed(channel):
    channel.deliver()

def caller(unknown):
    mixed(Pager())
    mixed(unknown)
",
            ),
        ],
        &[
            "Job::process -> OrderService::fulfil [parameter-flow]",
            "notify -> Mailer::deliver [parameter-flow]",
        ],
    );
}

#[test]
fn swift_and_objective_c_call_each_other_through_selectors() {
    check(
        &[
            (
                "Player.swift",
                "import Foundation
@objc class Player: NSObject {
  @objc func play(song: String, at time: Int) {}
  @objc(stopNow) func stop() {}
  func hidden() {}
}
func boot(rec: Recorder) { rec.record(withName: \"x\") }
",
            ),
            (
                "Ctl.m",
                "#import \"App-Swift.h\"
@implementation Recorder
- (void)recordWithName:(NSString *)name {}
@end
@implementation Ctl
- (void)go { Player *p = [[Player alloc] init]; [p playWithSong:@\"x\" at:3]; [p stopNow]; [p hidden]; }
@end
",
            ),
        ],
        &[
            "Ctl::go -> Player::play [swift-objc-bridge]",
            "Ctl::go -> Player::stop [swift-objc-bridge]",
            "boot -> Recorder::recordWithName: [swift-objc-bridge]",
        ],
    );
}

#[test]
fn store_actions_are_reached_through_the_store() {
    check(
        &[
            (
                "src/bear.ts",
                "export const useBearStore = create((set, get) => ({
  bears: 0,
  increase: () => set((s) => ({ bears: s.bears + 1 })),
  removeAll() { set({ bears: 0 }); get().increase(); },
}));
export const useFishStore = create((set, get) => ({
  increase: () => set({}),
  removeAll() {},
}));
",
            ),
            (
                "src/decoy.ts",
                "export class Decoy { addItem() {} removeAll() {} increase() {} }
export class Second { addItem() {} removeAll() {} increase() {} }
",
            ),
            (
                "src/shop.ts",
                "export const useCart = defineStore('cart', {
  state: () => ({ n: 0 }),
  actions: { addItem(x) { this.n++; }, reset() {} },
});
",
            ),
            (
                "src/store.ts",
                "export const store = createStore({
  actions: { login({ commit }, u) { commit('SET_USER', u); } },
  mutations: { SET_USER(state, u) { state.u = u; } },
});
",
            ),
            (
                "src/page.ts",
                "import { useBearStore } from './bear';
import { useCart } from './shop';
import { store } from './store';
export function Bears() { const inc = useBearStore((s) => s.increase); inc(); }
export function wipe() { useBearStore.getState().removeAll(); }
export function checkout() { const cart = useCart(); cart.addItem(3); }
export function signIn() { store.dispatch('login'); }
export function unrelated(cart) { cart.reset(); }
",
            ),
        ],
        &[
            "removeAll -> increase [zustand-store]",
            "Bears -> increase [zustand-store]",
            "wipe -> removeAll [zustand-store]",
            "checkout -> addItem [pinia-store]",
            "signIn -> login [vuex-dispatch]",
            "login -> SET_USER [vuex-dispatch]",
        ],
    );
}

#[test]
fn mixed_in_methods_come_from_the_copied_module() {
    check(
        &[
            (
                "lib/application.js",
                "var app = exports = module.exports = {};
app.init = function init() { this.defaultConfiguration(); };
app.defaultConfiguration = function defaultConfiguration() {};
app.handle = function handle(req, res, callback) {};
",
            ),
            (
                "lib/express.js",
                "var mixin = require('merge-descriptors');
var proto = require('./application');
exports = module.exports = createApplication;
function createApplication() {
  var app = function(req, res, next) { app.handle(req, res, next); };
  mixin(app, proto, false);
  app.init();
  other.init();
  return app;
}
",
            ),
            (
                "lib/decoy.js",
                "class A { init() {} handle() {} paint() {} }
class B { init() {} handle() {} paint() {} }
",
            ),
            (
                "lib/widget.js",
                "const methods = { paint() {}, resize() {} };
class Widget { draw() { this.paint(); } }
Object.assign(Widget.prototype, methods);
class Plain { draw() { this.paint(); } }
",
            ),
        ],
        &[
            "createApplication::app -> handle [cjs-mixin]",
            "createApplication -> init [cjs-mixin]",
            "Widget::draw -> methods::paint [cjs-mixin]",
        ],
    );
}
