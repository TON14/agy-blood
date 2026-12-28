"use strict";

const fs = require("node:fs");

function fail(msg) {
  console.error("T11_WASM_FAIL: " + msg);
  process.exit(1);
}

function assertEq(label, got, want) {
  if (got !== want) {
    fail(`${label}: got=${got} want=${want}`);
  }
}

function expectedHash(arr, seed) {
  let h = seed >>> 0;
  for (let i = 0; i < arr.length; i++) {
    h = (Math.imul(h, 0x9e3779b1) + (arr[i] >>> 0)) >>> 0;
  }
  return h;
}

(async () => {
  const wasmPath = process.argv[2];
  const bytes = fs.readFileSync(wasmPath);
  const mod = await WebAssembly.compile(bytes);
  const imports = WebAssembly.Module.imports(mod);
  if (imports.length !== 0) {
    fail(`expected 0 imports, got ${imports.length}`);
  }
  const inst = await WebAssembly.instantiate(mod, {});
  const ex = inst.exports;
  if (typeof ex.__wasm_call_ctors === "function") {
    ex.__wasm_call_ctors();
  }
  if (!ex.memory) fail("missing memory export");
  if (typeof ex.blood_alloc !== "function" || typeof ex.blood_free !== "function") {
    fail("missing blood_alloc/blood_free exports");
  }
  if (typeof ex.wasm_bounds_check_f32 !== "function" || typeof ex.wasm_mix_hash_u32 !== "function") {
    fail("missing required function exports");
  }

  function alloc(n) {
    const p = ex.blood_alloc(n, 16) >>> 0;
    if (p === 0) fail(`blood_alloc(${n}, 16) returned 0`);
    return p;
  }

  const outMin = alloc(4);
  const outMax = alloc(4);

  // NULL-safety checks on wasm_bounds_check_f32
  assertEq("null out_min", ex.wasm_bounds_check_f32(0, 0, 0, outMax), -1);
  assertEq("null out_max", ex.wasm_bounds_check_f32(0, 0, outMin, 0), -1);
  assertEq("empty null ptr", ex.wasm_bounds_check_f32(0, 0, outMin, outMax), 0);
  assertEq("nonempty null ptr", ex.wasm_bounds_check_f32(0, 4, outMin, outMax), -1);

  // Valid 9-element array (2 SIMD chunks + 1 tail)
  const valid = new Float32Array([3.5, -2.25, 9.0, 0.0, -0.0, 4.25, -11.5, 1.0, 17.75]);
  const fptr = alloc(valid.length * 4);
  new Float32Array(ex.memory.buffer, fptr, valid.length).set(valid);
  assertEq("empty nonnull ptr", ex.wasm_bounds_check_f32(fptr, 0, outMin, outMax), 0);
  assertEq("valid bounds rc", ex.wasm_bounds_check_f32(fptr, valid.length, outMin, outMax), 1);
  const dv = new DataView(ex.memory.buffer);
  assertEq("valid min", dv.getFloat32(outMin, true), -11.5);
  assertEq("valid max", dv.getFloat32(outMax, true), 17.75);

  // Sentinel values must remain untouched when returning -2 (non-finite).
  const SENTINEL_MIN = 123.5;
  const SENTINEL_MAX = -456.25;

  // NaN in every SIMD lane (0..3) and tail (index 8)
  for (const idx of [0, 1, 2, 3, 4, 8]) {
    const bad = new Float32Array(valid);
    bad[idx] = NaN;
    new Float32Array(ex.memory.buffer, fptr, bad.length).set(bad);
    dv.setFloat32(outMin, SENTINEL_MIN, true);
    dv.setFloat32(outMax, SENTINEL_MAX, true);
    assertEq(`NaN at ${idx}`, ex.wasm_bounds_check_f32(fptr, bad.length, outMin, outMax), -2);
    assertEq(`NaN at ${idx} out_min untouched`, dv.getFloat32(outMin, true), SENTINEL_MIN);
    assertEq(`NaN at ${idx} out_max untouched`, dv.getFloat32(outMax, true), SENTINEL_MAX);
  }

  // +Inf and -Inf in SIMD lane and tail
  for (const [idx, val] of [[1, Infinity], [2, -Infinity], [8, Infinity], [8, -Infinity]]) {
    const bad = new Float32Array(valid);
    bad[idx] = val;
    new Float32Array(ex.memory.buffer, fptr, bad.length).set(bad);
    dv.setFloat32(outMin, SENTINEL_MIN, true);
    dv.setFloat32(outMax, SENTINEL_MAX, true);
    assertEq(`Inf ${val} at ${idx}`, ex.wasm_bounds_check_f32(fptr, bad.length, outMin, outMax), -2);
    assertEq(`Inf ${val} at ${idx} out_min untouched`, dv.getFloat32(outMin, true), SENTINEL_MIN);
    assertEq(`Inf ${val} at ${idx} out_max untouched`, dv.getFloat32(outMax, true), SENTINEL_MAX);
  }

  // NULL-safety and wrapping overflow checks on wasm_mix_hash_u32
  assertEq("hash empty null", ex.wasm_mix_hash_u32(0, 0, 0x12345678) >>> 0, 0x12345678);
  assertEq("hash nonempty null", ex.wasm_mix_hash_u32(0, 5, 0xcafebabe) >>> 0, 0xcafebabe);

  const uvals = new Uint32Array([0xffffffff, 0xffffffff, 0x80000001, 0x12345678, 0xdeadbeef]);
  const uptr = alloc(uvals.length * 4);
  new Uint32Array(ex.memory.buffer, uptr, uvals.length).set(uvals);
  assertEq("hash empty nonnull", ex.wasm_mix_hash_u32(uptr, 0, 0x55aa55aa) >>> 0, 0x55aa55aa);
  assertEq(
    "hash wrap overflow",
    ex.wasm_mix_hash_u32(uptr, uvals.length, 0xcafebabe) >>> 0,
    expectedHash(uvals, 0xcafebabe),
  );

  ex.blood_free(uptr, uvals.length * 4);
  ex.blood_free(fptr, valid.length * 4);
  ex.blood_free(outMax, 4);
  ex.blood_free(outMin, 4);

  console.log("T11_WASM_OK");
})().catch((e) => fail(String(e)));
