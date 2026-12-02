import assert from "node:assert/strict";
import { test } from "node:test";
import vm from "node:vm";
import { routingScript } from "../extension/pac.mjs";

test("PAC uses one-label wildcards and exact exceptions with no proxy fallback", () => {
  const context = vm.createContext({});
  vm.runInContext(
    routingScript({
      listener: "127.0.0.1:1888",
      domains: ["*.one.test", "exact.test", 'x";throw 1;//'],
    }),
    context,
  );
  for (const host of ["sub.one.test", "EXACT.test."]) {
    assert.equal(context.FindProxyForURL("", host), "PROXY 127.0.0.1:1888");
  }
  for (const host of [
    "one.test",
    "deep.sub.one.test",
    "fakeexact.test",
    "other.test",
  ]) {
    assert.equal(context.FindProxyForURL("", host), "DIRECT");
  }
});
