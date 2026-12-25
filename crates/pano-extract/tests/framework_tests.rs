//! End-to-end checks per framework: real source text through `extract_file`, the built-in packs
//! and the router mount linker. Each test lists every HTTP, RPC, topic and binding contract that
//! the sources state, so an extra contract fails the test as much as a missing one.

use std::collections::BTreeSet;

use pano_contracts::{
    ContractEngine, ContractRole, DependencySet, DriftKind, EmittedContract, FileFacts, LinkReport,
    analyze_contracts, http_contract_key,
};
use pano_core::{ContractKind, FileId};
use pano_extract::extract_file;

fn emit(deps: &[&str], files: &[(&str, &str)]) -> Vec<EmittedContract> {
    let facts: Vec<FileFacts> = files
        .iter()
        .zip(1..)
        .map(|((path, source), id)| {
            let extracted =
                extract_file(path, source.as_bytes()).unwrap_or_else(|e| panic!("{path}: {e}"));
            let mut facts = extracted.file_facts;
            facts.file_id = FileId(id);
            facts
        })
        .collect();
    let mut set = DependencySet::from_deps(deps.iter().copied());
    for import in facts.iter().flat_map(|f| &f.imports) {
        set.add_dep(&import.module_path);
    }
    ContractEngine::with_defaults()
        .expect("built-in packs")
        .evaluate(&facts, &set)
        .contracts
}

fn report(deps: &[&str], files: &[(&str, &str)]) -> LinkReport {
    analyze_contracts(&emit(deps, files))
}

/// `P http::GET::/users/{} handler` for a producer, `C http::GET::/users/{}` for a consumer.
fn lines(contracts: &[EmittedContract]) -> BTreeSet<String> {
    contracts
        .iter()
        .filter(|c| {
            !matches!(
                c.contract_type,
                ContractKind::Table | ContractKind::Migration
            )
        })
        .map(|c| {
            if c.role == ContractRole::Consumer {
                format!("C {}", c.key)
            } else {
                format!("P {} {}", c.key, c.symbol_name.as_deref().unwrap_or("-"))
            }
        })
        .collect()
}

/// Expected lines use `P GET /users/:id handler` for HTTP and the plain key for other kinds.
fn check(deps: &[&str], files: &[(&str, &str)], expected: &[&str]) {
    let expected: BTreeSet<String> = expected
        .iter()
        .map(|line| {
            let parts: Vec<&str> = line.split(' ').collect();
            match parts[..] {
                [role, method, path, ref rest @ ..] if path.starts_with('/') => {
                    let key = http_contract_key(method, path);
                    std::iter::once(role)
                        .chain([key.as_str()])
                        .chain(rest.iter().copied())
                        .collect::<Vec<_>>()
                        .join(" ")
                }
                _ => (*line).to_owned(),
            }
        })
        .collect();
    let actual = lines(&emit(deps, files));
    let missing: Vec<_> = expected.difference(&actual).collect();
    let extra: Vec<_> = actual.difference(&expected).collect();
    assert!(
        missing.is_empty() && extra.is_empty(),
        "missing: {missing:#?}\nextra: {extra:#?}"
    );
}

#[test]
fn django_paths_regexes_and_included_urlconfs() {
    check(
        &["django"],
        &[
            (
                "shop/urls.py",
                r##"from django.urls import include, path, re_path
from . import views

urlpatterns = [
    path("", views.home),
    path("orders/<int:pk>/", views.OrderDetail.as_view(), name="order"),
    re_path(r"^archive/(?P<year>[0-9]{4})/$", views.archive),
    path("api/", include("billing.urls")),
]
"##,
            ),
            (
                "billing/urls.py",
                r##"from django.urls import path
from .views import invoices

urlpatterns = [path("invoices/", invoices)]
"##,
            ),
        ],
        &[
            "P ANY / views.home",
            "P ANY /orders/{pk} views.OrderDetail",
            "P ANY /archive/{year} views.archive",
            "P ANY /api/invoices invoices",
        ],
    );
}

#[test]
fn flask_routes_and_blueprint_prefixes() {
    check(
        &["flask"],
        &[
            (
                "app/orders.py",
                r##"from flask import Blueprint

bp = Blueprint("orders", __name__, url_prefix="/orders")

@bp.route("/", methods=["GET", "POST"])
def orders():
    return []

@bp.get("/<int:order_id>")
def order(order_id):
    return {}
"##,
            ),
            (
                "app/users.py",
                r##"from flask import Blueprint

users_bp = Blueprint("users", __name__)

@users_bp.route("/<name>")
def profile(name):
    return {}
"##,
            ),
            (
                "app/main.py",
                r##"from flask import Flask
from app.orders import bp
from app.users import users_bp

app = Flask(__name__)
app.register_blueprint(bp)
app.register_blueprint(users_bp, url_prefix="/api/users")

@app.route("/health")
def health():
    return "ok"
"##,
            ),
        ],
        &[
            "P GET /orders orders",
            "P POST /orders orders",
            "P GET /orders/{id} order",
            "P GET /api/users/{name} profile",
            "P GET /health health",
        ],
    );
}

#[test]
fn rails_routes_resources_and_namespaces() {
    check(
        &[],
        &[(
            "config/routes.rb",
            r##"Rails.application.routes.draw do
  root "home#index"
  get "/about", to: "pages#about"
  post "login" => "sessions#create"
  resources :orders, only: [:index, :show] do
    member do
      post :cancel
    end
  end
  namespace :admin do
    resources :users, only: %i[index]
  end
end
"##,
        )],
        &[
            "P GET / home::index",
            "P GET /about pages::about",
            "P POST /login sessions::create",
            "P GET /orders orders::index",
            "P GET /orders/{id} orders::show",
            "P POST /orders/{id}/cancel cancel",
            "P GET /admin/users users::index",
        ],
    );
}

#[test]
fn laravel_verbs_groups_and_resources() {
    check(
        &[],
        &[
            (
                "routes/web.php",
                r##"<?php
use Illuminate\Support\Facades\Route;
use App\Http\Controllers\OrderController;

Route::get('/orders/{order}', [OrderController::class, 'show']);
Route::post('/login', 'AuthController@login');
Route::prefix('admin')->group(function () {
    Route::get('/stats', [StatsController::class, 'index']);
});
Route::resource('photos', PhotoController::class)->only(['index']);
"##,
            ),
            (
                "routes/api.php",
                r##"<?php
use Illuminate\Support\Facades\Route;
Route::apiResource('users', UserController::class);
"##,
            ),
        ],
        &[
            "P GET /orders/{order} OrderController::show",
            "P POST /login AuthController::login",
            "P GET /admin/stats StatsController::index",
            "P GET /photos PhotoController::index",
            "P GET /api/users UserController::index",
            "P POST /api/users UserController::store",
            "P GET /api/users/{id} UserController::show",
            "P PUT /api/users/{id} UserController::update",
            "P PATCH /api/users/{id} UserController::update",
            "P DELETE /api/users/{id} UserController::destroy",
        ],
    );
}

#[test]
fn codeigniter_3_and_4_routes() {
    check(
        &[],
        &[
            (
                "application/config/routes.php",
                r##"<?php
$route['default_controller'] = 'welcome';
$route['404_override'] = '';
$route['products/(:num)'] = 'catalog/lookup/$1';
"##,
            ),
            (
                "app/Config/Routes.php",
                r##"<?php
$routes->get('users/(:segment)', 'Users::show/$1');
$routes->group('api', function ($routes) {
    $routes->post('orders', 'Orders::create');
});
"##,
            ),
        ],
        &[
            "P ANY /products/{id} catalog::lookup",
            "P GET /users/{id} Users::show",
            "P POST /api/orders Orders::create",
        ],
    );
}

#[test]
fn drupal_routing_yml() {
    check(
        &[],
        &[(
            "modules/shop/shop.routing.yml",
            r##"shop.cart:
  path: '/cart/{id}'
  defaults:
    _controller: '\Drupal\shop\Controller\CartController::view'
  methods: [GET]
"##,
        )],
        &["P GET /cart/{id} CartController::view"],
    );
}

#[test]
fn nestjs_controllers() {
    check(
        &["@nestjs/common"],
        &[
            (
                "src/orders.controller.ts",
                r##"import { Controller, Get, Post, Param } from '@nestjs/common';

@Controller('orders')
export class OrdersController {
  @Get()
  findAll() { return []; }

  @Get(':id')
  findOne(@Param('id') id: string) { return id; }

  @Post('/bulk')
  @HttpCode(202)
  createMany() {}
}
"##,
            ),
            (
                "src/main.ts",
                r##"import { NestFactory } from '@nestjs/core';
async function bootstrap() {
  const app = await NestFactory.create(AppModule);
  app.setGlobalPrefix('api');
  await app.listen(3000);
}
"##,
            ),
        ],
        &[
            "P GET /api/orders findAll",
            "P GET /api/orders/{id} findOne",
            "P POST /api/orders/bulk createMany",
        ],
    );
}

#[test]
fn aspnet_controllers_and_minimal_apis() {
    check(
        &[],
        &[
            (
                "Controllers/OrdersController.cs",
                r##"using Microsoft.AspNetCore.Mvc;

[ApiController]
[Route("api/[controller]")]
public class OrdersController : ControllerBase
{
    [HttpGet]
    public IActionResult List() => Ok();

    [HttpGet("{id:int}")]
    public IActionResult Get(int id) => Ok();

    [HttpDelete("/admin/orders/{id}")]
    public IActionResult Remove(int id) => Ok();
}
"##,
            ),
            (
                "Program.cs",
                r##"var app = builder.Build();
app.MapGet("/health", Health.Check);
var users = app.MapGroup("/users");
users.MapPost("/", CreateUser);
app.Run();
"##,
            ),
        ],
        &[
            "P GET /api/orders List",
            "P GET /api/orders/{id} Get",
            "P DELETE /admin/orders/{id} Remove",
            "P GET /health Health.Check",
            "P POST /users CreateUser",
        ],
    );
}

#[test]
fn vapor_routes_and_groups() {
    check(
        &[],
        &[(
            "Sources/App/routes.swift",
            r##"import Vapor

func routes(_ app: Application) throws {
    app.get("hello", ":name") { req -> String in "hi" }
    let api = app.grouped("api")
    api.post("users", use: createUser)
    app.group("admin") { admin in
        admin.delete("users", ":id", use: removeUser)
    }
}
"##,
        )],
        &[
            "P GET /hello/{name} routes",
            "P POST /api/users createUser",
            "P DELETE /admin/users/{id} removeUser",
        ],
    );
}

#[test]
fn play_conf_routes() {
    check(
        &[],
        &[(
            "conf/routes",
            r##"# Home page
GET     /                    controllers.HomeController.index()
GET     /orders/:id          controllers.OrderController.show(id: Long)
POST    /orders              controllers.OrderController.create
->      /admin               admin.Routes
"##,
        )],
        &[
            "P GET / controllers.HomeController.index",
            "P GET /orders/{id} controllers.OrderController.show",
            "P POST /orders controllers.OrderController.create",
        ],
    );
}

#[test]
fn go_chi_routes_and_nested_blocks() {
    check(
        &[],
        &[(
            "main.go",
            r##"package main

import "github.com/go-chi/chi/v5"

func main() {
	r := chi.NewRouter()
	r.Get("/health", health)
	r.Route("/users", func(r chi.Router) {
		r.Get("/{id}", getUser)
		r.Post("/", createUser)
	})
}
"##,
        )],
        &[
            "P GET /health health",
            "P GET /users/{id} getUser",
            "P POST /users createUser",
        ],
    );
}

#[test]
fn go_echo_and_fiber_groups() {
    check(
        &[],
        &[
            (
                "echo.go",
                r##"package main

import "github.com/labstack/echo/v4"

func main() {
	e := echo.New()
	g := e.Group("/v1")
	g.GET("/orders/:id", showOrder)
}
"##,
            ),
            (
                "fiber.go",
                r##"package main

import "github.com/gofiber/fiber/v2"

func serve() {
	app := fiber.New()
	api := app.Group("/api")
	api.Post("/items", h.CreateItem)
}
"##,
            ),
        ],
        &[
            "P GET /v1/orders/{id} showOrder",
            "P POST /api/items h.CreateItem",
        ],
    );
}

#[test]
fn go_net_http_patterns() {
    check(
        &[],
        &[(
            "server.go",
            r##"package main

import "net/http"

func main() {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /items/{id}", getItem)
	http.HandleFunc("/legacy", legacy)
}
"##,
        )],
        &["P GET /items/{id} getItem", "P ANY /legacy legacy"],
    );
}

#[test]
fn gin_groups() {
    check(
        &["github.com/gin-gonic/gin"],
        &[(
            "router.go",
            r##"package main

import "github.com/gin-gonic/gin"

func main() {
	r := gin.Default()
	v1 := r.Group("/v1")
	admin := v1.Group("/admin")
	r.GET("/ping", ping)
	v1.POST("/orders", createOrder)
	admin.DELETE("/orders/:id", removeOrder)
}
"##,
        )],
        &[
            "P GET /ping ping",
            "P POST /v1/orders createOrder",
            "P DELETE /v1/admin/orders/{id} removeOrder",
        ],
    );
}

#[test]
fn goframe_meta_tags_and_groups() {
    check(
        &[],
        &[
            (
                "api/user.go",
                r##"package api

import "github.com/gogf/gf/v2/frame/g"

type CreateUserReq struct {
	g.Meta `path:"/users" method:"post" tags:"User"`
	Name string
}
"##,
            ),
            (
                "cmd/main.go",
                r##"package cmd

import "github.com/gogf/gf/v2/net/ghttp"

func serve(s *ghttp.Server) {
	s.Group("/api", func(group *ghttp.RouterGroup) {
		group.GET("/orders", listOrders)
	})
}
"##,
            ),
        ],
        &["P POST /users CreateUser", "P GET /api/orders listOrders"],
    );
}

#[test]
fn axum_method_chains_and_nested_routers() {
    check(
        &["axum"],
        &[(
            "src/main.rs",
            r##"use axum::{routing::{get, post}, Router};
mod users;

fn app() -> Router {
    let api = Router::new().route("/orders", get(list_orders).post(create_order));
    Router::new()
        .route("/health", get(health))
        .nest("/api", api)
}
"##,
        )],
        &[
            "P GET /health health",
            "P GET /api/orders list_orders",
            "P POST /api/orders create_order",
        ],
    );
}

#[test]
fn express_router_mounted_in_another_file() {
    check(
        &["express"],
        &[
            (
                "src/routes/orders.js",
                r##"const express = require('express');
const router = express.Router();
router.get('/:id', auth, showOrder);
router.post('/', orders.create);
module.exports = router;
"##,
            ),
            (
                "src/app.js",
                r##"const express = require('express');
const ordersRouter = require('./routes/orders');
const app = express();
app.use(express.json());
app.use('/api/orders', ordersRouter);
app.get('/health', (req, res) => res.send('ok'));
"##,
            ),
        ],
        &[
            "P GET /api/orders/{id} showOrder",
            "P POST /api/orders orders.create",
            "P GET /health -",
        ],
    );
}

#[test]
fn elysia_plugins_and_prefixes() {
    check(
        &["elysia"],
        &[
            (
                "src/users.ts",
                r##"import { Elysia } from 'elysia';
export const users = new Elysia({ prefix: '/users' }).get('/:id', getUser);
"##,
            ),
            (
                "src/index.ts",
                r##"import { Elysia } from 'elysia';
import { users } from './users';
const app = new Elysia({ prefix: '/api' }).use(users).get('/health', health);
"##,
            ),
        ],
        &["P GET /api/users/{id} getUser", "P GET /api/health health"],
    );
}

#[test]
fn react_router_elements_objects_and_links() {
    check(
        &["react", "react-router-dom"],
        &[
            (
                "src/App.tsx",
                r##"import { Routes, Route, Link, useNavigate } from 'react-router-dom';
import { OrderPage } from './OrderPage';

export function App() {
  return (
    <Routes>
      <Route path="/orders" element={<OrdersLayout />}>
        <Route path=":id" element={<OrderPage />} />
      </Route>
    </Routes>
  );
}

export function Menu() {
  const navigate = useNavigate();
  return <Link to="/orders/42" onClick={() => navigate('/settings')}>Open</Link>;
}
"##,
            ),
            (
                "src/router.tsx",
                r##"import { createBrowserRouter } from 'react-router-dom';
export const router = createBrowserRouter([
  { path: '/settings', element: <Settings />, children: [{ path: 'profile', element: <Profile /> }] },
]);
"##,
            ),
        ],
        &[
            "P GET /orders OrdersLayout",
            "P GET /orders/{id} OrderPage",
            "P GET /settings Settings",
            "P GET /settings/profile Profile",
            "C GET /orders/42",
            "C GET /settings",
        ],
    );
}

#[test]
fn tanstack_file_and_code_routes() {
    check(
        &["@tanstack/react-router"],
        &[
            (
                "src/routes/posts.$postId.tsx",
                r##"import { createFileRoute, Link } from '@tanstack/react-router';
export const Route = createFileRoute('/_app/posts/$postId')({ component: PostPage });
function PostPage() { return <Link to="/about">About</Link>; }
"##,
            ),
            (
                "src/router.tsx",
                r##"import { createRootRoute, createRoute } from '@tanstack/react-router';
const rootRoute = createRootRoute();
const adminRoute = createRoute({ getParentRoute: () => rootRoute, path: 'admin', component: Admin });
const usersRoute = createRoute({ getParentRoute: () => adminRoute, path: 'users', component: Users });
"##,
            ),
        ],
        &[
            "P GET /posts/{postId} PostPage",
            "P GET /admin Admin",
            "P GET /admin/users Users",
            "C GET /about",
        ],
    );
}

#[test]
fn vue_router_records_and_nuxt_files() {
    check(
        &["vue-router", "nuxt"],
        &[
            (
                "src/router/index.ts",
                r##"import { createRouter } from 'vue-router';
import Home from '../views/Home.vue';
export default createRouter({ routes: [
  { path: '/', component: Home },
  { path: '/users/:id', component: () => import('../views/UserView.vue') },
] });
"##,
            ),
            (
                "src/views/Home.vue",
                r##"<script setup lang="ts">
import { useRouter } from 'vue-router';
const router = useRouter();
function open() { router.push('/users/7'); }
</script>
<template><RouterLink to="/about">About</RouterLink></template>
"##,
            ),
            (
                "pages/blog/[slug].vue",
                r##"<template><h1>Post</h1></template>
"##,
            ),
            (
                "server/api/orders.post.ts",
                r##"export default defineEventHandler(() => ({}));
"##,
            ),
        ],
        &[
            "P GET / Home",
            "P GET /users/{id} UserView",
            "C GET /users/7",
            "C GET /about",
            "P GET /blog/{slug} GET",
            "P POST /api/orders POST",
        ],
    );
}

#[test]
fn sveltekit_pages_endpoints_and_goto() {
    check(
        &["@sveltejs/kit"],
        &[
            (
                "src/routes/orders/[id]/+page.svelte",
                r##"<script lang="ts">
  import { goto } from '$app/navigation';
  function back() { goto('/orders'); }
</script>
<a href="/help">Help</a>
<button on:click={back}>Back</button>
"##,
            ),
            (
                "src/routes/api/orders/+server.ts",
                r##"export async function GET() { return new Response('[]'); }
export async function POST({ request }) { return new Response('{}'); }
"##,
            ),
        ],
        &[
            "P GET /orders/{id} GET",
            "C GET /orders",
            "C GET /help",
            "P GET /api/orders GET",
            "P POST /api/orders POST",
        ],
    );
}

#[test]
fn a_local_variable_named_like_a_verb_is_not_an_endpoint() {
    let body = r##"export const GET = async ({ platform }) => {
  const head = await platform.env.BUCKET.head('key');
  const options = buildOptions(head);
  return new Response(options);
};
export const POST = withAuth(save);
"##;
    check(
        &["@sveltejs/kit"],
        &[("src/routes/api/audio/+server.ts", body)],
        &["P GET /api/audio GET", "P POST /api/audio POST"],
    );
    check(
        &["next"],
        &[("app/api/audio/route.ts", body)],
        &["P GET /api/audio GET", "P POST /api/audio POST"],
    );
}

#[test]
fn astro_pages_endpoints_and_links() {
    check(
        &["astro"],
        &[
            (
                "src/pages/blog/[slug].astro",
                r##"---
import Layout from '../../layouts/Layout.astro';
---
<Layout><a href="/about">About</a></Layout>
"##,
            ),
            (
                "src/pages/api/search.ts",
                r##"export async function GET() { return new Response('[]'); }
"##,
            ),
        ],
        &[
            "P GET /blog/{slug} GET",
            "C GET /about",
            "P GET /api/search GET",
        ],
    );
}

#[test]
fn angular_routes_lazy_modules_and_navigation() {
    check(
        &["@angular/core", "@angular/router"],
        &[
            (
                "src/app/app.routes.ts",
                r##"import { Routes } from '@angular/router';
import { HomeComponent } from './home.component';
export const routes: Routes = [
  { path: '', component: HomeComponent },
  { path: 'users/:id', loadComponent: () => import('./user').then(m => m.UserComponent) },
  { path: 'admin', loadChildren: () => import('./admin/admin.routes').then(m => m.ADMIN_ROUTES) },
];
"##,
            ),
            (
                "src/app/admin/admin.routes.ts",
                r##"import { Routes } from '@angular/router';
export const ADMIN_ROUTES: Routes = [{ path: 'audit', component: AuditComponent }];
"##,
            ),
            (
                "src/app/home.component.ts",
                r##"import { Component } from '@angular/core';
import { Router } from '@angular/router';
@Component({ selector: 'app-home', template: '<app-user></app-user>' })
export class HomeComponent {
  constructor(private router: Router) {}
  open() { this.router.navigate(['/admin/audit']); }
}
"##,
            ),
        ],
        &[
            "P GET / HomeComponent",
            "P GET /users/{id} UserComponent",
            "P GET /admin/audit AuditComponent",
            "C GET /admin/audit",
            "P di::component:app-home HomeComponent",
            "C di::component:app-user",
            "P GET /admin -",
        ],
    );
}

#[test]
fn expo_file_routes_and_navigation() {
    check(
        &["expo-router", "react-native"],
        &[
            (
                "app/(tabs)/orders/[id].tsx",
                r##"import { useRouter, Link } from 'expo-router';
export default function OrderScreen() {
  const router = useRouter();
  return <Link href="/settings" onPress={() => router.push('/(tabs)/orders/7')}>Go</Link>;
}
"##,
            ),
            (
                "app/api/orders+api.ts",
                r##"export function GET() { return Response.json([]); }
"##,
            ),
            (
                "app/_layout.tsx",
                r##"export default function Layout() { return null; }
"##,
            ),
        ],
        &[
            "P GET /orders/{id} GET",
            "C GET /settings",
            "C GET /orders/7",
            "P GET /api/orders GET",
        ],
    );
}

#[test]
fn tauri_commands_and_invoke() {
    check(
        &[],
        &[
            (
                "src-tauri/src/main.rs",
                r##"#[tauri::command]
async fn load_orders(limit: u32) -> Vec<String> { vec![] }

fn main() {
    tauri::Builder::default().invoke_handler(tauri::generate_handler![load_orders]);
}
"##,
            ),
            (
                "src/orders.ts",
                r##"import { invoke } from '@tauri-apps/api/core';
export async function orders() { return await invoke<string[]>('load_orders', { limit: 5 }); }
"##,
            ),
        ],
        &[
            "P grpc::tauri::load_orders load_orders",
            "C grpc::tauri::load_orders",
        ],
    );
}

#[test]
fn razor_page_directives_and_links() {
    check(
        &[],
        &[(
            "Pages/Counter.razor",
            r##"@page "/counter/{Id:int}"
<a href="/orders">Orders</a>
<button @onclick="Increment">Add</button>
@code {
    void Increment() { }
}
"##,
        )],
        &["P GET /counter/{id} Counter", "C GET /orders"],
    );
}

#[test]
fn fetch_and_axios_methods_link_or_drift() {
    let server = (
        "src/server.ts",
        r#"
import express from 'express';
const app = express();
app.post('/api/users', createUser);
app.get('/api/users', listUsers);
"#,
    );
    let client = (
        "web/client.ts",
        r#"
import axios from 'axios';
const http = axios.create({ baseURL: '/api' });
export async function load() { return await axios.get<User[]>('/api/users'); }
export async function add(u: User) { return http.post<User>('/users', u); }
export async function replace(u: User) { return fetch('/api/users', { method: 'PUT', body: '' }); }
export async function plain() { return fetch('/api/users'); }
export async function dynamic(init: RequestInit) { return fetch('/api/users', init); }
"#,
    );
    let files = [server, client];
    check(
        &["express"],
        &files,
        &[
            "P POST /api/users createUser",
            "P GET /api/users listUsers",
            "C GET /api/users",
            "C POST /api/users",
            "C PUT /api/users",
            "C ANY /api/users",
        ],
    );
    let report = report(&["express"], &files);
    let put = http_contract_key("PUT", "/api/users");
    assert!(
        report.links.iter().all(|l| l.normalized_key != put),
        "PUT must not match: {:?}",
        report.links
    );
    assert!(
        report
            .drift_warnings
            .iter()
            .any(|w| w.kind == DriftKind::MethodDrift && w.key == put),
        "{:?}",
        report.drift_warnings
    );
}

#[test]
fn fastapi_prefixes_link_to_fetch_in_the_same_and_in_other_files() {
    let files = [
        (
            "api/orders.py",
            r#"
from fastapi import APIRouter

router = APIRouter(prefix="/orders")

@router.get("/{order_id}")
async def get_order(order_id: int):
    return {}
"#,
        ),
        (
            "api/main.py",
            r#"
from fastapi import APIRouter, FastAPI
from api import orders
from api.users import router as users_router

app = FastAPI()
local = APIRouter(prefix="/local")

@local.post("/ping")
def ping():
    return {}

app.include_router(local)
app.include_router(orders.router, prefix="/api")
app.include_router(users_router, prefix="/api/users")
"#,
        ),
        (
            "api/users.py",
            r#"
from fastapi import APIRouter

router = APIRouter()

@router.delete("/{user_id}")
def remove_user(user_id: int):
    return {}
"#,
        ),
        (
            "web/client.ts",
            r#"
export const a = (id: string) => fetch(`/api/orders/${id}`);
export const b = () => fetch('/local/ping', { method: 'POST' });
export const c = (id: string) => fetch(`/api/users/${id}`, { method: 'DELETE' });
"#,
        ),
    ];
    check(
        &["fastapi"],
        &files,
        &[
            "P GET /api/orders/{id} get_order",
            "P POST /local/ping ping",
            "P DELETE /api/users/{id} remove_user",
            "C GET /api/orders/{id}",
            "C POST /local/ping",
            "C DELETE /api/users/{id}",
        ],
    );
    let report = report(&["fastapi"], &files);
    assert_eq!(report.links.len(), 3, "{:?}", report.links);
}

#[test]
fn topics_link_python_to_go_without_self_matches() {
    let files = [
        (
            "svc/publisher.py",
            r#"
import redis
r = redis.Redis()

def created(topic):
    r.publish("orders.created", "{}")
    r.publish(topic, "{}")
"#,
        ),
        (
            "svc/worker.go",
            r#"
package svc

func Run(ctx context.Context, rdb *redis.Client) {
	sub := rdb.Subscribe(ctx, "orders.created")
	defer sub.Close()
	rdb.Subscribe(ctx, topic)
}
"#,
        ),
    ];
    let contracts = emit(&["redis"], &files);
    let topics: Vec<_> = contracts
        .iter()
        .filter(|c| c.contract_type == ContractKind::Topic)
        .map(|c| (c.key.as_str(), c.role))
        .collect();
    assert_eq!(
        topics,
        [
            ("topic::orders.created", ContractRole::Producer),
            ("topic::orders.created", ContractRole::Consumer)
        ]
    );
    assert_eq!(report(&["redis"], &files).links.len(), 1);
}

#[test]
fn update_statements_name_tables_and_rust_strings_do_not() {
    let tables = |path: &str, source: &str| -> Vec<String> {
        emit(&[], &[(path, source)])
            .into_iter()
            .filter(|c| c.contract_type == ContractKind::Table)
            .map(|c| c.key)
            .collect()
    };
    assert_eq!(
        tables(
            "db.py",
            "def f(c):\n    c.execute(\"UPDATE orders SET state = 'paid' WHERE id = 1\")\n"
        ),
        ["table::orders"]
    );
    assert_eq!(
        tables(
            "members.ts",
            "export const q = sql`EXISTS (SELECT 1 FROM workspace_members m WHERE m.id = ${id})`;\n"
        ),
        ["table::workspace_members"]
    );
    let rust = r##"
fn f(a_dir: &str, c: u8) -> bool {
    let from = String::from("update the cache from disk");
    let quote = b'"';
    let from_dir = Path::from(a_dir).is_dir();
    println!("copied from {} into {}", a_dir, from);
    assert!(a_dir.contains("select from the list"), "insert into nowhere");
    is_nc(c) || c == b'"' || from_dir || quote == c
}
"##;
    assert_eq!(tables("src/lib.rs", rust), Vec::<String>::new());
}

fn edges(path: &str, source: &str) -> BTreeSet<String> {
    extract_file(path, source.as_bytes())
        .expect("extracts")
        .refs
        .iter()
        .map(|r| format!("{:?} {}", r.edge_kind, r.target_name))
        .collect()
}

#[test]
fn jsx_elements_give_render_edges() {
    let refs = edges(
        "src/App.tsx",
        "export function App() {\n  return <main><UserCard id={1} /><Menu.Item>x</Menu.Item></main>;\n}\n",
    );
    assert!(
        refs.contains("Calls UserCard") && refs.contains("Calls Item"),
        "{refs:?}"
    );
    assert!(!refs.iter().any(|r| r.ends_with(" main")), "{refs:?}");
}

#[test]
fn template_components_and_handlers_give_edges() {
    let vue = edges(
        "src/Home.vue",
        "<script setup lang=\"ts\">\nfunction save() {}\n</script>\n<template><UserCard @click=\"save\" /></template>\n",
    );
    assert!(
        vue.iter().any(|r| r.ends_with(" UserCard")) && vue.iter().any(|r| r.ends_with(" save")),
        "{vue:?}"
    );
    let razor = edges(
        "Pages/Counter.razor",
        "<button @onclick=\"Increment\">+</button>\n@code {\n  void Increment() { }\n}\n",
    );
    assert!(razor.iter().any(|r| r.ends_with(" Increment")), "{razor:?}");
}

#[test]
fn terraform_references_carry_the_qualified_name_of_their_target() {
    let main = extract_file(
        "main.tf",
        b"resource \"aws_s3_bucket\" \"logs\" {}\ndata \"aws_ami\" \"u\" {}\nvariable \"region\" {}\nmodule \"net\" {\n  source = \"./net\"\n}\n",
    )
    .expect("extracts");
    let policy = extract_file(
        "policy.tf",
        b"resource \"aws_x\" \"p\" {\n  a = aws_s3_bucket.logs.id\n  b = data.aws_ami.u.id\n  c = var.region\n  d = module.net.vpc_id\n}\n",
    )
    .expect("extracts");
    let refs: BTreeSet<String> = policy
        .refs
        .iter()
        .filter_map(|r| Some(format!("{}.{}", r.receiver.as_deref()?, r.target_name)))
        .collect();
    for name in [
        "aws_s3_bucket.logs",
        "data.aws_ami.u",
        "var.region",
        "module.net",
    ] {
        assert!(
            main.nodes.iter().any(|n| n.qualified_name == name),
            "no node {name}"
        );
        assert!(refs.contains(name), "{name} not in {refs:?}");
    }
}

#[test]
fn routers_that_a_package_file_re_exports_keep_their_mount_prefix() {
    check(
        &["fastapi", "express"],
        &[
            (
                "api/routers/crawler.py",
                "from fastapi import APIRouter\nrouter = APIRouter(prefix=\"/crawler\")\n\n@router.get(\"/logs\")\ndef logs():\n    return []\n",
            ),
            (
                "api/routers/__init__.py",
                "from .crawler import router as crawler_router\n__all__ = [\"crawler_router\"]\n",
            ),
            (
                "api/main.py",
                "from fastapi import FastAPI\nfrom .routers import crawler_router\napp = FastAPI()\napp.include_router(crawler_router, prefix=\"/api\")\n",
            ),
            (
                "web/routes/users.ts",
                "import { Router } from 'express';\nconst router = Router();\nrouter.get('/me', me);\nexport default router;\n",
            ),
            (
                "web/routes/index.ts",
                "export { default as users } from './users';\n",
            ),
            (
                "web/app.ts",
                "import express from 'express';\nimport { users } from './routes';\nconst app = express();\napp.use('/users', users);\n",
            ),
        ],
        &["P GET /api/crawler/logs logs", "P GET /users/me me"],
    );
}

#[test]
fn a_jsx_tag_with_string_props_names_its_component() {
    for (tag, target) in [
        ("<Header title=\"Orders\" />", "Header"),
        ("<Header title=\"Orders\" subtitle=\"Today\" />", "Header"),
        ("<Header title=\"Orders\">x</Header>", "Header"),
        ("<Header\n    title=\"Orders\"\n  />", "Header"),
        ("<Header title={title} />", "Header"),
        ("<Header />", "Header"),
        ("<Menu.Item label=\"Save\" />", "Item"),
    ] {
        let refs = edges(
            "src/OrdersPage.tsx",
            &format!("export function OrdersPage({{ title }}) {{\n  return {tag};\n}}\n"),
        );
        assert!(refs.contains(&format!("Calls {target}")), "{tag}: {refs:?}");
        for text in ["Orders", "Today", "Save"] {
            assert!(!refs.iter().any(|r| r.ends_with(&format!(" {text}"))), "{tag}: {refs:?}");
        }
    }
}

/// Method of the only client call in `source`.
fn fetch_method(path: &str, source: &str) -> String {
    let calls = extract_file(path, source.as_bytes()).expect("extracts").file_facts.client_calls;
    assert_eq!(calls.len(), 1, "{source}");
    calls[0].method.clone()
}

#[test]
fn fetch_options_variables_state_the_method_only_when_it_is_certain() {
    let in_function = |body: &str| format!("export function f(cond: boolean) {{\n{body}\n}}\n");
    let call = "return fetch('/api/orders', opts);";
    for (body, want) in [
        ("const opts = { method: 'PUT' };", "PUT"),
        ("const opts = { method: 'PUT' } as const;", "PUT"),
        ("const opts = { method: 'PUT' } satisfies RequestInit;", "PUT"),
        ("const opts: RequestInit = ({ method: 'PUT' });", "PUT"),
        ("const base = { method: 'PUT' }; const opts = base;", "PUT"),
        ("const opts = { headers: {} };", "GET"),
        ("const opts = { method: 'PUT' }; opts.headers = {};", "PUT"),
        ("if (cond) { const opts = { method: 'POST' }; use(opts); } const opts = { method: 'PUT' };", "PUT"),
        // The value is not certain.
        ("let opts = { method: 'PUT' }; if (cond) opts = { method: 'POST' };", "ANY"),
        ("const opts = {}; if (cond) opts.method = 'POST';", "ANY"),
        ("const opts = {}; opts[key] = 'POST';", "ANY"),
        ("const opts = {}; Object.assign(opts, extra);", "ANY"),
        ("const opts = cond ? { method: 'PUT' } : { method: 'POST' };", "ANY"),
        ("const opts = { ...extra };", "ANY"),
        ("const { opts } = extra;", "ANY"),
        ("const opts = makeOptions();", "ANY"),
        ("const opts = opts;", "ANY"),
    ] {
        let source = in_function(&format!("{body}\n{call}"));
        assert_eq!(fetch_method("web/client.ts", &source), want, "{body}");
    }

    let module = "const opts = { method: 'PUT' };\n";
    for (source, want) in [
        (format!("{module}export const f = () => fetch('/api/orders', opts);\n"), "PUT"),
        (format!("{module}export const f = (opts) => fetch('/api/orders', opts);\n"), "ANY"),
        (format!("{module}export const f = opts => fetch('/api/orders', opts);\n"), "ANY"),
        (format!("{module}for (const opts of all) fetch('/api/orders', opts);\n"), "ANY"),
        (format!("{module}export function f() {{ var g = 1; {{ var opts = h(); }} return fetch('/api/orders', opts); }}\n"), "ANY"),
        (format!("export {module}export async function f() {{ return await fetch<Order>('/api/orders', opts); }}\n"), "PUT"),
        (format!("function g() {{ {module} }}\nexport const f = () => fetch('/api/orders', opts);\n"), "ANY"),
    ] {
        assert_eq!(fetch_method("web/client.ts", &source), want, "{source}");
    }
}

#[test]
fn a_put_through_an_options_variable_drifts_from_a_post_route() {
    let files = [
        (
            "src/server.ts",
            "import express from 'express';\nconst app = express();\napp.post('/api/orders', createOrder);\n",
        ),
        (
            "web/client.ts",
            "export function replace() {\n  const opts = { method: 'PUT' };\n  return fetch('/api/orders', opts);\n}\n",
        ),
    ];
    check(&["express"], &files, &["P POST /api/orders createOrder", "C PUT /api/orders"]);
    let report = report(&["express"], &files);
    assert!(report.links.is_empty(), "{:?}", report.links);
    let put = http_contract_key("PUT", "/api/orders");
    assert!(
        report
            .drift_warnings
            .iter()
            .any(|w| w.kind == DriftKind::MethodDrift && w.key == put),
        "{:?}",
        report.drift_warnings
    );
}

/// The line-based call facts carry the options text, for packs that read no syntax tree.
#[test]
fn call_facts_carry_the_options_object_of_a_variable() {
    let options = |source: &str| {
        let facts = extract_file("web/client.ts", source.as_bytes()).expect("extracts").file_facts;
        let call = facts.calls.into_iter().find(|c| c.callee == "fetch").expect("fetch call");
        call.args[1].clone()
    };
    let object = "{ method: 'PUT', body: '}' }";
    assert_eq!(options(&format!("const opts = {object};\nfetch('/a', opts);\n")), object);
    for source in [
        "const opts = { method: 'PUT' };\nopts.method = 'POST';\nfetch('/a', opts);\n",
        "const opts = { method: 'PUT' };\nfunction f(opts) {\n  return fetch('/a', opts);\n}\n",
        "let opts = { method: 'PUT' };\nopts = other;\nfetch('/a', opts);\n",
        "const opts = pick();\nfetch('/a', opts);\n",
    ] {
        assert_eq!(options(source), "opts", "{source}");
    }
}

#[test]
fn only_certain_path_constants_reach_the_facts() {
    let constants = |path: &str, source: &str| {
        extract_file(path, source.as_bytes())
            .expect("extracts")
            .file_facts
            .string_constants
            .into_iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        constants(
            "api/config.py",
            "import os\nAPI_PREFIX = \"/api\"\nTYPED: str = '/v1'\nSECRET = \"sk-live-123\"\nDB = \"postgres://u:p@h/db\"\nENV = os.getenv(\"P\", \"/x\")\nHOLE = f\"/{ENV}\"\nTWICE = \"/a\"\nTWICE = \"/b\"\nBRANCH = \"/a\"\nif DEBUG:\n    BRANCH = \"/debug\"\n    ONLY = \"/debug\"\n\ndef f():\n    LOCAL = \"/local\"\n",
        ),
        ["API_PREFIX=/api", "TYPED=/v1"]
    );
    assert_eq!(
        constants(
            "src/config.ts",
            "export const API_PREFIX = '/api' as const;\nconst V1: string = `/v1`;\nconst HOLE = `/${V1}`;\nlet mutable = '/m';\nfunction f() { const local = '/l'; }\n",
        ),
        ["API_PREFIX=/api", "V1=/v1"]
    );
    assert_eq!(
        constants(
            "config/config.go",
            "package config\n\nconst apiPrefix = \"/api\"\n\nconst (\n\tV1 string = \"/v1\"\n\tCount = 3\n)\n\nvar changed = \"/c\"\n",
        ),
        ["V1=/v1", "apiPrefix=/api"]
    );
}

const FETCH_ORDERS: (&str, &str) = (
    "web/client.ts",
    "export const load = () => fetch('/api/orders');\n",
);

#[test]
fn a_mount_prefix_can_be_a_constant() {
    let router = "from fastapi import APIRouter\nrouter = APIRouter()\n\n@router.get(\"/orders\")\ndef orders():\n    return []\n";
    let config = ("api/config.py", "API_PREFIX = \"/api\"\n");
    let linked = ["P GET /api/orders orders", "C GET /api/orders"];
    for (main, with_config) in [
        ("from fastapi import FastAPI\nfrom api.orders import router\nAPI_PREFIX = \"/api\"\napp = FastAPI()\napp.include_router(router, prefix=API_PREFIX)\n", false),
        ("from fastapi import FastAPI\nfrom api.orders import router\nfrom api.config import API_PREFIX\napp = FastAPI()\napp.include_router(router, prefix=API_PREFIX)\n", true),
        ("from fastapi import FastAPI\nfrom api.orders import router\nfrom .config import API_PREFIX as BASE\napp = FastAPI()\napp.include_router(\n    router,\n    prefix=BASE,\n)\n", true),
        ("from fastapi import FastAPI\nfrom api.orders import router\nfrom api import config\napp = FastAPI()\napp.include_router(router, prefix=config.API_PREFIX)\n", true),
    ] {
        let mut files = vec![("api/orders.py", router), ("api/main.py", main), FETCH_ORDERS];
        files.extend(with_config.then_some(config));
        check(&["fastapi"], &files, &linked);
        assert_eq!(report(&["fastapi"], &files).links.len(), 1, "{main}");
    }
    // The prefix of the router itself.
    check(
        &["fastapi"],
        &[
            config,
            ("api/orders.py", "from fastapi import APIRouter\nfrom api.config import API_PREFIX\nrouter = APIRouter(prefix=API_PREFIX)\n\n@router.get(\"/orders\")\ndef orders():\n    return []\n"),
        ],
        &["P GET /api/orders orders"],
    );
}

#[test]
fn flask_and_express_prefixes_can_be_imported_constants() {
    check(
        &["flask", "express"],
        &[
            ("shop/config.py", "PREFIX = \"/shop\"\n"),
            ("shop/bills.py", "from flask import Blueprint\nbp = Blueprint(\"bills\", __name__)\n\n@bp.route(\"/bills\")\ndef bills():\n    return []\n"),
            ("shop/app.py", "from flask import Flask\nfrom shop.bills import bp\nfrom shop.config import PREFIX\napp = Flask(__name__)\napp.register_blueprint(bp, url_prefix=PREFIX)\n"),
            ("web/config.ts", "export const API_PREFIX = '/api';\n"),
            ("web/users.ts", "import { Router } from 'express';\nconst router = Router();\nrouter.get('/me', me);\nexport default router;\n"),
            ("web/app.ts", "import express from 'express';\nimport { API_PREFIX } from './config';\nimport { auth } from './auth';\nimport users from './users';\nconst app = express();\napp.use(API_PREFIX, auth, users);\n"),
            ("web/auth.ts", "export function auth() {}\n"),
        ],
        &["P GET /shop/bills bills", "P GET /api/me me"],
    );
}

#[test]
fn an_unknown_mount_prefix_stays_visible_in_the_path() {
    let router = "from fastapi import APIRouter\nrouter = APIRouter(prefix=\"/orders\")\n\n@router.get(\"/\")\ndef orders():\n    return []\n";
    for prefix in ["get_prefix()", "UNKNOWN_VAR", "settings.API_PREFIX", "config[\"prefix\"]"] {
        let main = format!("from fastapi import FastAPI\nfrom api.orders import router\napp = FastAPI()\napp.include_router(router, prefix={prefix})\n");
        check(
            &["fastapi"],
            &[("api/orders.py", router), ("api/main.py", &main)],
            &["P GET /{unresolved_prefix}/orders orders"],
        );
        let own = format!("from fastapi import APIRouter\nrouter = APIRouter(prefix={prefix})\n\n@router.get(\"/orders\")\ndef orders():\n    return []\n");
        check(
            &["fastapi"],
            &[("api/orders.py", &own)],
            &["P GET /{unresolved_prefix}/orders orders"],
        );
    }
}
