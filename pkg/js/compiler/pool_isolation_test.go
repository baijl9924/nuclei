package compiler

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/stretchr/testify/require"
)

func TestPooledExecutionIsolatesGlobalsPrototypesAndBuiltins(t *testing.T) {
	c := New()
	execOpts := func(src string) *ExecuteOptions {
		s := src
		return &ExecuteOptions{
			Source: &s,
			TimeoutVariants: &types.Timeouts{
				JsCompilerExecutionTimeout: 5 * time.Second,
			},
		}
	}

	// Run 1: passes args colliding with built-in globals (bytes, structs, log, to_json, atob),
	// writes undeclared globals, mutates Object.prototype, and tampers with a required module.
	poisonSrc := `
		leakedGlobal = "tenant-a-secret";
		Object.prototype.pollutedProp = "from-tenant-a";
		globalThis[Symbol.for("nuclei.leak")] = "sym-secret";
		require("nuclei/http").tamperedProp = "from-tenant-a";
		ExportAs("arg_bytes", String(bytes));
		ExportAs("arg_to_json", String(to_json));
		true;
	`
	poisonProg, err := SourceAutoMode(poisonSrc, false)
	require.NoError(t, err)

	poisonArgs := NewExecuteArgs()
	poisonArgs.Args["bytes"] = "shadowed-bytes"
	poisonArgs.Args["structs"] = "shadowed-structs"
	poisonArgs.Args["log"] = "shadowed-log"
	poisonArgs.Args["to_json"] = "shadowed-to_json"
	poisonArgs.Args["atob"] = "shadowed-atob"

	// Run 1 executes through executeWithPoolingProgram; because executed runtimes
	// are discarded rather than returned to gojapool, subsequent executions must
	// always receive a clean VM (guarding against regressions if reuse is re-added).
	res1, err := c.ExecuteWithOptions(context.Background(), poisonProg, poisonArgs, execOpts(poisonSrc))
	require.NoError(t, err)
	require.Equal(t, "shadowed-bytes", res1["arg_bytes"])
	require.Equal(t, "shadowed-to_json", res1["arg_to_json"])

	// Run 2: subsequent pooled executions (sequential and concurrent) must NEVER see
	// leaked globals, prototype pollution, or missing/deleted built-ins.
	checkSrc := `
		ExportAs("leaked", typeof leakedGlobal);
		ExportAs("proto", typeof ({}).pollutedProp);
		ExportAs("sym", typeof globalThis[Symbol.for("nuclei.leak")]);
		ExportAs("mod", typeof require("nuclei/http").tamperedProp);
		ExportAs("bytes", typeof bytes);
		ExportAs("structs", typeof structs);
		ExportAs("log", typeof log);
		ExportAs("to_json", typeof to_json);
		ExportAs("atob", typeof atob);
		ExportAs("decoded", atob("aGVsbG8="));
		true;
	`
	checkProg, err := SourceAutoMode(checkSrc, false)
	require.NoError(t, err)

	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			res2, err := c.ExecuteWithOptions(context.Background(), checkProg, NewExecuteArgs(), execOpts(checkSrc))
			require.NoError(t, err)
			require.Equal(t, "undefined", res2["leaked"], "undeclared global leaked across pooled JS executions")
			require.Equal(t, "undefined", res2["proto"], "Object.prototype mutation leaked across pooled JS executions")
			require.Equal(t, "undefined", res2["sym"], "Symbol global property leaked across pooled JS executions")
			require.Equal(t, "undefined", res2["mod"], "mutated require module leaked across pooled JS executions")
			require.Equal(t, "object", res2["bytes"], "built-in bytes must survive arg collision")
			require.Equal(t, "object", res2["structs"], "built-in structs must survive arg collision")
			require.Equal(t, "function", res2["log"], "built-in log must survive arg collision")
			require.Equal(t, "function", res2["to_json"], "built-in to_json must survive arg collision")
			require.Equal(t, "function", res2["atob"], "built-in atob must survive arg collision")
			require.Equal(t, "hello", res2["decoded"])
		})
	}
	wg.Wait()
}

func TestSessionCleanupRestoresShadowedBuiltinsOnReusedRuntime(t *testing.T) {
	rt := createNewRuntime()
	src := `bytes + ":" + to_json + ":" + atob + ":" + Object + ":" + JSON + ":" + typeof require + ":" + template`
	prog, err := SourceAutoMode(src, false)
	require.NoError(t, err)

	args := NewExecuteArgs()
	// Shadow both enumerable built-ins (bytes, to_json, atob, require) and non-enumerable
	// ECMAScript built-ins (Object, JSON), plus the ephemeral template global.
	args.Args["bytes"] = "arg-bytes"
	args.Args["to_json"] = "arg-to-json"
	args.Args["atob"] = "arg-atob"
	args.Args["Object"] = "arg-object"
	args.Args["JSON"] = "arg-json"
	args.Args["require"] = "arg-require"
	args.Args["template"] = "arg-template"
	args.Args["customTemp"] = "temp"

	val, err := executeWithRuntime(context.Background(), rt, prog, args, &ExecuteOptions{}, nil)
	require.NoError(t, err)
	require.Equal(t, "arg-bytes:arg-to-json:arg-atob:arg-object:arg-json:function:arg-template", val.String())

	// Pre-existing enumerable and non-enumerable built-ins must be restored; ephemeral args deleted.
	require.NotNil(t, rt.Get("bytes"), "bytes built-in was permanently deleted by cleanupCommon")
	require.NotNil(t, rt.Get("to_json"), "to_json built-in was permanently deleted by cleanupCommon")
	require.NotNil(t, rt.Get("atob"), "atob built-in was permanently deleted by cleanupCommon")
	require.NotNil(t, rt.Get("Object"), "non-enumerable Object built-in was permanently deleted by cleanupCommon")
	require.NotNil(t, rt.Get("JSON"), "non-enumerable JSON built-in was permanently deleted by cleanupCommon")
	require.NotNil(t, rt.Get("require"), "require built-in was permanently deleted by cleanupCommon")
	require.Nil(t, rt.Get("template"), "ephemeral template global should be removed by cleanupCommon")
	require.Nil(t, rt.Get("customTemp"), "temporary arg should be removed by cleanupCommon")

	checkProg, err := SourceAutoMode(`typeof bytes.NewBuffer + ":" + typeof to_json + ":" + atob("b2s=") + ":" + typeof Object.keys + ":" + JSON.stringify({a:1}) + ":" + typeof require`, false)
	require.NoError(t, err)
	val2, err := executeWithRuntime(context.Background(), rt, checkProg, NewExecuteArgs(), &ExecuteOptions{}, nil)
	require.NoError(t, err)
	require.Equal(t, `function:function:ok:function:{"a":1}:function`, val2.String())
}
