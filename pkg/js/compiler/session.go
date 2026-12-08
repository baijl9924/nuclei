package compiler

import (
	"context"
	"fmt"
	"time"

	"github.com/projectdiscovery/goja"
)

// sessionState represents the various states a session can be in during its lifecycle.
type sessionState uint8

const (
	sessionRunning sessionState = iota
	sessionCompleted
	sessionFailed
	sessionAbandoned
)

type gojaRunResult struct {
	result goja.Value
	err    error
}

// sessionConfig defines the configuration for a session, including the runtime,
// program, arguments, and lifecycle hooks for preparation, cleanup, and result
// finalization. It also includes callbacks for handling resource release and
// abandonment scenarios.
type sessionConfig struct {
	ctx     context.Context
	runtime *goja.Runtime
	program *goja.Program
	args    *ExecuteArgs
	opts    *ExecuteOptions

	prepareRuntime func(*goja.Runtime) error
	cleanupRuntime func(*goja.Runtime)
	finalizeResult func(*goja.Runtime, goja.Value) (goja.Value, error)

	returnRuntime        func(*goja.Runtime)
	releaseSlot          func()
	releaseAbandonedSlot func()
	onAbandon            func(error)
}

type savedGlobal struct {
	existed bool
	value   goja.Value
}

// session encapsulates the execution of a single JavaScript program, managing
// its lifecycle, including preparation, execution, and cleanup.
type session struct {
	config sessionConfig

	resultChan chan gojaRunResult
	state      sessionState

	// savedGlobals restores pre-existing own globals before finalizeResult (e.g.
	// to_json for stringify) and for benign executeWithRuntime reuse; production
	// paths discard executed VMs in pool.go rather than reusing untrusted runtimes.
	savedGlobals   map[string]savedGlobal
	commonPrepared bool
	commonCleaned  bool
	pathPrepared   bool
	pathCleaned    bool
}

func newSession(config sessionConfig) *session {
	if config.args == nil {
		config.args = NewExecuteArgs()
	}
	if config.opts == nil {
		config.opts = &ExecuteOptions{}
	}
	return &session{
		config:     config,
		resultChan: make(chan gojaRunResult, 1),
	}
}

func executeWithRuntime(ctx context.Context, runtime *goja.Runtime, p *goja.Program, args *ExecuteArgs, opts *ExecuteOptions, onOrphanExit func()) (goja.Value, error) {
	session := newSession(sessionConfig{
		ctx:                  ctx,
		runtime:              runtime,
		program:              p,
		args:                 args,
		opts:                 opts,
		releaseAbandonedSlot: onOrphanExit,
	})
	return session.run()
}

func (s *session) run() (goja.Value, error) {
	defer s.releaseAfterExit()
	defer s.cleanupPath()
	defer s.cleanupCommon()

	s.prepareCommon()
	if s.config.prepareRuntime != nil {
		s.pathPrepared = true
		if err := s.config.prepareRuntime(s.config.runtime); err != nil {
			s.state = sessionFailed
			return nil, err
		}
	}
	if s.config.opts.Callback != nil {
		if err := s.config.opts.Callback(s.config.runtime); err != nil {
			s.state = sessionFailed
			return nil, err
		}
	}

	s.start()
	result, err := s.wait()
	if err != nil {
		return nil, err
	}
	if result.err != nil {
		s.state = sessionFailed
		return nil, result.err
	}

	s.cleanupCommon()
	if s.config.finalizeResult != nil {
		value, err := s.config.finalizeResult(s.config.runtime, result.result)
		if err != nil {
			s.state = sessionFailed
			return nil, err
		}
		s.state = sessionCompleted
		return value, nil
	}

	s.state = sessionCompleted
	return result.result, nil
}

func (s *session) prepareCommon() {
	s.commonPrepared = true

	s.config.runtime.ClearInterrupt()
	globalObj := s.config.runtime.GlobalObject()
	var ownProps map[string]struct{}
	loadOwnProps := func() bool {
		if ownProps != nil {
			return true
		}
		var ownNames []string
		if ex := s.config.runtime.Try(func() {
			ownNames = globalObj.GetOwnPropertyNames()
		}); ex != nil {
			return false
		}
		ownProps = make(map[string]struct{}, len(ownNames))
		for _, prop := range ownNames {
			ownProps[prop] = struct{}{}
		}
		return true
	}

	s.savedGlobals = make(map[string]savedGlobal, 1+len(s.config.args.Args))
	saveAndSet := func(name string, val any) {
		if _, alreadySaved := s.savedGlobals[name]; !alreadySaved {
			// Probe Get first so normal args avoid GetOwnPropertyNames(), which would
			// materialize all lazy ECMAScript built-ins on goja's global object.
			var prev goja.Value
			if ex := s.config.runtime.Try(func() {
				prev = globalObj.Get(name)
			}); ex != nil {
				return
			}
			if prev == nil {
				s.savedGlobals[name] = savedGlobal{existed: false}
			} else if !loadOwnProps() {
				return
			} else if _, existed := ownProps[name]; existed {
				s.savedGlobals[name] = savedGlobal{existed: true, value: prev}
			} else {
				s.savedGlobals[name] = savedGlobal{existed: false}
			}
		}
		_ = s.config.runtime.Set(name, val)
	}
	saveAndSet("template", s.config.args.TemplateCtx)
	for k, v := range s.config.args.Args {
		saveAndSet(k, v)
	}

	executionCtx := s.config.ctx
	if s.config.opts.TimeoutVariants != nil {
		s.config.runtime.SetContextValue("timeoutVariants", s.config.opts.TimeoutVariants)
		executionCtx = context.WithValue(executionCtx, "timeoutVariants", s.config.opts.TimeoutVariants) //nolint:staticcheck
	}
	if s.config.opts.ProxyURL != "" {
		s.config.runtime.SetContextValue("proxyURL", s.config.opts.ProxyURL)
		executionCtx = context.WithValue(executionCtx, "proxyURL", s.config.opts.ProxyURL) //nolint:staticcheck
	}
	if len(s.config.opts.CustomHeaders) > 0 {
		headers := append([]string(nil), s.config.opts.CustomHeaders...)
		s.config.runtime.SetContextValue("customHeaders", headers)
		executionCtx = context.WithValue(executionCtx, "customHeaders", headers) //nolint:staticcheck
	}
	s.config.runtime.SetContextValue("executionId", s.config.opts.ExecutionId)
	s.config.runtime.SetContextValue("ctx", executionCtx)
	// Go calls derive their context from this, so the execution timeout also
	// cancels a library call in flight instead of leaving it running
	s.config.runtime.SetContext(executionCtx)
	enableRequire(s.config.runtime)
}

func (s *session) start() {
	go func() {
		defer func() {
			if r := recover(); r != nil {
				s.resultChan <- gojaRunResult{err: fmt.Errorf("panic: %s", r)}
			}
		}()

		result, err := s.config.runtime.RunProgram(s.config.program)
		s.resultChan <- gojaRunResult{result: result, err: err}
	}()
}

func (s *session) wait() (gojaRunResult, error) {
	select {
	case <-s.config.ctx.Done():
		contextErr := s.config.ctx.Err()
		s.config.runtime.Interrupt(contextErr)

		timer := time.NewTimer(time.Second)
		defer timer.Stop()

		select {
		case result := <-s.resultChan:
			return result, nil
		case <-timer.C:
			return gojaRunResult{}, s.abandon(contextErr)
		}
	case result := <-s.resultChan:
		return result, nil
	}
}

func (s *session) abandon(contextErr error) error {
	s.state = sessionAbandoned
	err := fmt.Errorf("%w: %w", errRuntimeTerminationTimeout, contextErr)
	if s.config.releaseAbandonedSlot != nil {
		resultChan := s.resultChan
		releaseAbandonedSlot := s.config.releaseAbandonedSlot
		go func() {
			<-resultChan
			releaseAbandonedSlot()
		}()
	}
	if s.config.onAbandon != nil {
		s.config.onAbandon(err)
	}
	return err
}

func (s *session) cleanupCommon() {
	if s.state == sessionAbandoned || !s.commonPrepared || s.commonCleaned {
		return
	}
	s.commonCleaned = true

	globalObj := s.config.runtime.GlobalObject()
	for k, saved := range s.savedGlobals {
		if saved.existed {
			// Use DefineDataProperty instead of Set so cleanup never invokes
			// script-installed setters (preventing hangs and *goja.InterruptedError panics).
			if err := globalObj.DefineDataProperty(k, saved.value, goja.FLAG_TRUE, goja.FLAG_TRUE, goja.FLAG_NOT_SET); err != nil {
				_ = globalObj.DefineDataProperty(k, saved.value, goja.FLAG_NOT_SET, goja.FLAG_NOT_SET, goja.FLAG_NOT_SET)
			}
		} else {
			_ = globalObj.Delete(k)
		}
	}
	s.savedGlobals = nil
	if s.config.opts.Cleanup != nil {
		s.config.opts.Cleanup(s.config.runtime)
	}
	s.config.runtime.RemoveContextValue("executionId")
	s.config.runtime.RemoveContextValue("ctx")
	s.config.runtime.SetContext(context.TODO())
	s.config.runtime.RemoveContextValue("timeoutVariants")
	s.config.runtime.RemoveContextValue("proxyURL")
	s.config.runtime.RemoveContextValue("customHeaders")
}

func (s *session) cleanupPath() {
	if s.state == sessionAbandoned || !s.pathPrepared || s.pathCleaned {
		return
	}
	s.pathCleaned = true
	if s.config.cleanupRuntime != nil {
		s.config.cleanupRuntime(s.config.runtime)
	}
}

func (s *session) releaseAfterExit() {
	if s.state == sessionAbandoned {
		return
	}
	if s.config.returnRuntime != nil {
		s.config.returnRuntime(s.config.runtime)
	}
	if s.config.releaseSlot != nil {
		s.config.releaseSlot()
	}
}
