package recon

import (
	"reflect"
	"sort"
	"testing"
)

// minified resembles what Next.js/SWC emits for the Vesper client.
const minified = `"use strict";(self.webpackChunk=self.webpackChunk||[]).push([[1],{1:(e,t,n)=>{` +
	`let r=await a.get("/reports",{params:t});await a.patch(` + "`/reports/${e}`" + `,{status:n});` +
	`await a.post("/auth/login",o);await i.delete(` + "`/auth/sessions/${s.id}`" + `);` +
	`await a.put('/users/status',{s:1});await a.get("/conversations/"+c+"/messages");` +
	`let u=await fetch(` + "`${l}/upload/report-image`" + `,{method:"POST"});` +
	`m.get("Content-Type");new URLSearchParams(x).get("token");q.get("/_next/static/x.js");` +
	`a.post("https://example.com/collect");` +
	`null==h||h.emit("joinConversation",{conversationId:1});h.emit('sendMessage',d);` +
	`h.on("newMessage",f);h.once("callIncoming",g);h.on("connect",()=>{});h.on("disconnect",z);` +
	`w.on("error",k);w.emit("data",1);` +
	`Link,{href:"/auth/register",children:"Sign up"};r.push("/chat");` +
	`n.p+"static/chunks/app/auth/login/page-0a1b2c.js";"static/chunks/7023-9f8e.js"` +
	`}}]);`

func endpointKeys(eps []foundEndpoint) []string {
	var out []string
	for _, e := range eps {
		out = append(out, e.Method+" "+e.Path)
	}
	sort.Strings(out)
	return out
}

func TestExtractEndpoints(t *testing.T) {
	got := endpointKeys(extractEndpoints(minified))
	want := []string{
		" /upload/report-image",
		"DELETE /auth/sessions/{param}",
		"GET /conversations/{param}/messages",
		"GET /reports",
		"PATCH /reports/{param}",
		"POST /auth/login",
		"PUT /users/status",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("endpoints:\n got %q\nwant %q", got, want)
	}
}

func TestExtractEvents(t *testing.T) {
	emits, listens := extractEvents(minified)
	sort.Strings(emits)
	sort.Strings(listens)
	if want := []string{"joinConversation", "sendMessage"}; !reflect.DeepEqual(emits, want) {
		t.Errorf("emits = %q, want %q", emits, want)
	}
	if want := []string{"callIncoming", "newMessage"}; !reflect.DeepEqual(listens, want) {
		t.Errorf("listens = %q, want %q", listens, want)
	}
}

func TestExtractChunkPaths(t *testing.T) {
	got := extractChunkPaths(minified)
	sort.Strings(got)
	want := []string{"/_next/static/chunks/7023-9f8e.js", "/_next/static/chunks/app/auth/login/page-0a1b2c.js"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("chunks = %q, want %q", got, want)
	}
}

func TestExtractRoutes(t *testing.T) {
	got := extractRoutes(minified)
	sort.Strings(got)
	if want := []string{"/auth/register", "/chat"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("routes = %q, want %q", got, want)
	}
}

func TestExtractRoutesFromRedirects(t *testing.T) {
	js := `e.replace("/chat");(0,n.redirect)("/admin/reports");window.location.href="/auth/verify-pending";` +
		`s.replace("/api/auth/x");q.replace(/\//g,"-")`
	got := extractRoutes(js)
	sort.Strings(got)
	want := []string{"/admin/reports", "/auth/verify-pending", "/chat"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("routes = %q, want %q", got, want)
	}
}

func TestExtractEventsIgnoresRuntimeNoise(t *testing.T) {
	js := `process.on("unhandledRejection",a);process.on("uncaughtException",b);process.emit("rejectionHandled",c);` +
		`this.emit("upgrading",d);this.emit("upgradeError",e);this.emit("pollComplete");x.on("success",f);` +
		`s.emit("updateToken",t);s.on("tokenUpdated",u)`
	emits, listens := extractEvents(js)
	if !reflect.DeepEqual(emits, []string{"updateToken"}) || !reflect.DeepEqual(listens, []string{"tokenUpdated"}) {
		t.Fatalf("emits = %q, listens = %q", emits, listens)
	}
}

func TestNormalisePath(t *testing.T) {
	cases := map[string]string{
		"/reports":                "/reports",
		"/reports/${e}":           "/reports/{param}",
		"/a/${x.y}/b/${z}":        "/a/{param}/b/{param}",
		"/search?q=${q}":          "/search",
		"/files/${id}?download=1": "/files/{param}",
		"/trailing/":              "/trailing/",
		"/x/${a}${b}":             "/x/{param}",
		"/bad path":               "",
		"//evil.com/x":            "",
		"/_next/static/chunk.js":  "",
		"/favicon.ico":            "",
		"/x\\u002fy":              "",
		"/unterminated/${":        "",
	}
	for in, want := range cases {
		if got := normalisePath(in); got != want {
			t.Errorf("normalisePath(%q) = %q, want %q", in, got, want)
		}
	}
}
