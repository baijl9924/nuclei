package compiler

import (
	"context"
	"math"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/goja"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/stretchr/testify/require"
)

func mustCompileAuto(t *testing.T, src string) *goja.Program {
	t.Helper()
	prog, err := SourceAutoMode(src, false)
	require.NoError(t, err)
	return prog
}

func executeArgs(values map[string]any) *ExecuteArgs {
	args := NewExecuteArgs()
	for k, v := range values {
		args.Args[k] = v
	}
	return args
}

// TestPooledExecutionIsolatesGlobalsPrototypesAndBuiltins verifies that pooled
// executions never return runtimes to gojapool and isolate undeclared globals,
// prototype mutations, require modules, and shadowed built-ins.
func TestPooledExecutionIsolatesGlobalsPrototypesAndBuiltins(t *testing.T) {
	var created atomic.Int64
	previousPool := gojapool
	gojapool = &sync.Pool{
		New: func() any {
			created.Add(1)
			return createNewRuntime()
		},
	}
	t.Cleanup(func() { gojapool = previousPool })

	c := New()
	execOpts := func(src string, cb func(*goja.Runtime) error) *ExecuteOptions {
		s := src
		return &ExecuteOptions{
			Source:          &s,
			Callback:        cb,
			TimeoutVariants: &types.Timeouts{JsCompilerExecutionTimeout: 5 * time.Second},
		}
	}

	poisonSrc := `leakedGlobal = "tenant-a-secret"; Object.prototype.pollutedProp = "from-tenant-a"; globalThis[Symbol.for("nuclei.leak")] = "sym-secret"; require("nuclei/http").tamperedProp = "from-tenant-a"; ExportAs("arg_bytes", String(bytes)); ExportAs("arg_to_json", String(to_json)); true;`
	poisonArgs := executeArgs(map[string]any{
		"bytes": "shadowed-bytes", "structs": "shadowed-structs",
		"log": "shadowed-log", "to_json": "shadowed-to_json", "atob": "shadowed-atob",
	})

	var poisonRT *goja.Runtime
	res1, err := c.ExecuteWithOptions(t.Context(), mustCompileAuto(t, poisonSrc), poisonArgs, execOpts(poisonSrc, func(rt *goja.Runtime) error {
		poisonRT = rt
		return nil
	}))
	require.NoError(t, err)
	require.NotNil(t, poisonRT)
	require.Equal(t, "shadowed-bytes", res1["arg_bytes"])
	require.Equal(t, "shadowed-to_json", res1["arg_to_json"])

	checkSrc := `ExportAs("leaked", typeof leakedGlobal); ExportAs("proto", typeof ({}).pollutedProp); ExportAs("sym", typeof globalThis[Symbol.for("nuclei.leak")]); ExportAs("mod", typeof require("nuclei/http").tamperedProp); ExportAs("bytes", typeof bytes); ExportAs("structs", typeof structs); ExportAs("log", typeof log); ExportAs("to_json", typeof to_json); ExportAs("atob", typeof atob); ExportAs("decoded", atob("aGVsbG8=")); true;`
	checkProg := mustCompileAuto(t, checkSrc)

	assertClean := func(rt *goja.Runtime, res ExecuteResult) {
		require.NotNil(t, rt)
		require.NotSame(t, poisonRT, rt, "executed runtime must not be reused")
		for key, want := range map[string]string{
			"leaked": "undefined", "proto": "undefined", "sym": "undefined", "mod": "undefined",
			"bytes": "object", "structs": "object", "log": "function",
			"to_json": "function", "atob": "function", "decoded": "hello",
		} {
			require.Equal(t, want, res[key], "unexpected value for %s", key)
		}
	}

	var seqRT *goja.Runtime
	seqRes, err := c.ExecuteWithOptions(t.Context(), checkProg, NewExecuteArgs(), execOpts(checkSrc, func(rt *goja.Runtime) error {
		seqRT = rt
		return nil
	}))
	require.NoError(t, err)
	assertClean(seqRT, seqRes)

	const concurrency = 8
	type checkOutcome struct {
		rt  *goja.Runtime
		res ExecuteResult
		err error
	}
	outcomes := make([]checkOutcome, concurrency)
	var wg sync.WaitGroup
	for i := range concurrency {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			var rt *goja.Runtime
			res, runErr := c.ExecuteWithOptions(t.Context(), checkProg, NewExecuteArgs(), execOpts(checkSrc, func(got *goja.Runtime) error {
				rt = got
				return nil
			}))
			outcomes[idx] = checkOutcome{rt: rt, res: res, err: runErr}
		}(i)
	}
	wg.Wait()

	for _, out := range outcomes {
		require.NoError(t, out.err)
		assertClean(out.rt, out.res)
	}
	require.Equal(t, int64(2+concurrency), created.Load(), "each pooled execution must create a fresh runtime")
}

// TestPooledExecutionReleasesSlotsAcrossRuns verifies that discarding executed
// runtimes still releases pooljsc concurrency slots across sequential runs.
func TestPooledExecutionReleasesSlotsAcrossRuns(t *testing.T) {
	lazySgInit()
	oldConcurrency := GetPoolingJsVmConcurrency()
	cleanupCtx := context.WithoutCancel(t.Context())
	t.Cleanup(func() {
		SetPoolingJsVmConcurrency(oldConcurrency)
		sgResizeCheck(cleanupCtx)
	})
	SetPoolingJsVmConcurrency(2)
	sgResizeCheck(t.Context())

	initialCurrent := pooljsc.Current()
	src := `ExportAs("ok", "yes"); true;`
	prog := mustCompileAuto(t, src)

	c := New()
	for range 6 {
		s := src
		res, runErr := c.ExecuteWithOptions(t.Context(), prog, NewExecuteArgs(), &ExecuteOptions{
			Source:          &s,
			TimeoutVariants: &types.Timeouts{JsCompilerExecutionTimeout: 2 * time.Second},
		})
		require.NoError(t, runErr)
		require.Equal(t, "yes", res["ok"])
	}
	require.Equal(t, initialCurrent, pooljsc.Current())
}

// TestSessionCleanupRestoresShadowedBuiltinsOnReusedRuntime verifies that
// session cleanup restores shadowed own built-ins, preserves non-writable
// constants and inherited prototype methods, and deletes only ephemeral args.
func TestSessionCleanupRestoresShadowedBuiltinsOnReusedRuntime(t *testing.T) {
	rt := createNewRuntime()
	src := `bytes + ":" + to_json + ":" + atob + ":" + Object + ":" + JSON + ":" + typeof require + ":" + template + ":" + toString`
	args := executeArgs(map[string]any{
		"bytes": "arg-bytes", "to_json": "arg-to-json", "atob": "arg-atob",
		"Object": "arg-object", "JSON": "arg-json", "globalThis": "arg-globalthis",
		// enableRequire re-binds require after args injection; cleanup must restore, not delete it.
		"require": "arg-require", "undefined": "arg-undefined", "NaN": "arg-nan",
		"Infinity": "arg-infinity", "toString": "arg-tostring", "hasOwnProperty": "arg-hasown",
		"template": "arg-template", "customTemp": "temp",
	})

	val, err := executeWithRuntime(t.Context(), rt, mustCompileAuto(t, src), args, &ExecuteOptions{}, nil)
	require.NoError(t, err)
	require.Equal(t, "arg-bytes:arg-to-json:arg-atob:arg-object:arg-json:function:arg-template:arg-tostring", val.String())

	for _, fnName := range []string{"to_json", "atob", "require"} {
		_, ok := goja.AssertFunction(rt.Get(fnName))
		require.True(t, ok, "%s must be restored as a function", fnName)
	}
	for _, objName := range []string{"bytes", "Object", "JSON"} {
		require.IsType(t, (*goja.Object)(nil), rt.Get(objName), "%s must be restored as an object", objName)
	}
	require.Same(t, rt.GlobalObject(), rt.Get("globalThis"), "globalThis must be restored")
	require.True(t, goja.IsUndefined(rt.Get("undefined")), "undefined must remain undefined")
	require.True(t, math.IsNaN(rt.Get("NaN").ToFloat()), "NaN must remain NaN")
	require.True(t, math.IsInf(rt.Get("Infinity").ToFloat(), 1), "Infinity must remain +Inf")
	require.Nil(t, rt.Get("template"), "ephemeral template global must be deleted")
	require.Nil(t, rt.Get("customTemp"), "temporary arg must be deleted")

	ownNames := rt.GlobalObject().GetOwnPropertyNames()
	require.False(t, slices.Contains(ownNames, "toString"), "inherited toString shadow must be deleted")
	require.False(t, slices.Contains(ownNames, "hasOwnProperty"), "inherited hasOwnProperty shadow must be deleted")

	checkProg := mustCompileAuto(t, `typeof bytes.NewBuffer + ":" + typeof to_json + ":" + atob("b2s=") + ":" + typeof Object.keys + ":" + JSON.stringify({a:1}) + ":" + typeof require + ":" + ({}).toString() + ":" + Object.prototype.hasOwnProperty.call(globalThis, "toString")`)
	val2, err := executeWithRuntime(t.Context(), rt, checkProg, NewExecuteArgs(), &ExecuteOptions{}, nil)
	require.NoError(t, err)
	require.Equal(t, `function:function:ok:function:{"a":1}:function:[object Object]:false`, val2.String())
}

// TestSessionCleanupRestoresToJSONBeforeFinalizeResult verifies that shadowing
// to_json in a single execution still restores it before finalizeResult runs stringify.
func TestSessionCleanupRestoresToJSONBeforeFinalizeResult(t *testing.T) {
	type payload struct {
		Name string `json:"name"`
	}
	src := `ExportAs("shadow", String(to_json)); return payload;`
	s := src
	res, err := New().ExecuteWithOptions(t.Context(), mustCompileAuto(t, src), executeArgs(map[string]any{"to_json": "shadowed-to-json"}), &ExecuteOptions{
		Source:          &s,
		Callback:        func(rt *goja.Runtime) error { return rt.Set("payload", payload{Name: "nuclei"}) },
		TimeoutVariants: &types.Timeouts{JsCompilerExecutionTimeout: 5 * time.Second},
	})
	require.NoError(t, err)
	require.Equal(t, "shadowed-to-json", res["shadow"])
	require.Contains(t, res["response"], "\n  ", "stringify must use restored to_json pretty-printing")
	require.Contains(t, res["response"], "nuclei")
}

// TestSessionCleanupHandlesMaliciousAccessorsSafely verifies that session
// preparation and cleanup neither hang nor panic on script-installed setters
// (normal or timed-out exit) or throwing getters on reused runtimes.
func TestSessionCleanupHandlesMaliciousAccessorsSafely(t *testing.T) {
	t.Run("normal-exit-setter", func(t *testing.T) {
		rt := createNewRuntime()
		prog := mustCompileAuto(t, `Object.defineProperty(globalThis, "atob", { set() { while (true) {} }, configurable: true }); "done";`)
		val, err := executeWithRuntime(t.Context(), rt, prog, executeArgs(map[string]any{"atob": "arg-atob"}), &ExecuteOptions{}, nil)
		require.NoError(t, err)
		require.Equal(t, "done", val.String())

		fn, ok := goja.AssertFunction(rt.Get("atob"))
		require.True(t, ok, "configurable setter must be replaced with restored atob")
		decoded, err := fn(goja.Undefined(), rt.ToValue("b2s="))
		require.NoError(t, err)
		require.Equal(t, "ok", decoded.String())
	})

	t.Run("timeout-exit-setter", func(t *testing.T) {
		rt := createNewRuntime()
		prog := mustCompileAuto(t, `Object.defineProperty(globalThis, "atob", { set() { while (true) {} }, configurable: true }); while (true) {}`)
		ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
		defer cancel()

		var runErr error
		require.NotPanics(t, func() {
			_, runErr = executeWithRuntime(ctx, rt, prog, executeArgs(map[string]any{"atob": "arg-atob"}), &ExecuteOptions{}, nil)
		})
		require.ErrorIs(t, runErr, context.DeadlineExceeded)
		_, ok := goja.AssertFunction(rt.Get("atob"))
		require.True(t, ok, "atob must be restored without invoking setter on timeout")
	})

	t.Run("reused-runtime-throwing-getter", func(t *testing.T) {
		rt := createNewRuntime()
		_, err := executeWithRuntime(t.Context(), rt, mustCompileAuto(t, `Object.defineProperty(globalThis, "boom", { get() { throw new Error("getter-boom"); }, configurable: true }); "defined";`), NewExecuteArgs(), &ExecuteOptions{}, nil)
		require.NoError(t, err)

		var val goja.Value
		var runErr error
		require.NotPanics(t, func() {
			val, runErr = executeWithRuntime(t.Context(), rt, mustCompileAuto(t, `1 + 1`), executeArgs(map[string]any{"boom": "ignored"}), &ExecuteOptions{}, nil)
		})
		require.NoError(t, runErr)
		require.Equal(t, int64(2), val.ToInteger())
		require.True(t, slices.Contains(rt.GlobalObject().GetOwnPropertyNames(), "boom"))
	})
}
