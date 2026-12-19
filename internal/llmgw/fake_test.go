package llmgw

import (
	"context"
	"strings"
	"sync"
)

// fakeProvider answers from a script. errs are returned on successive calls first.
type fakeProvider struct {
	mu     sync.Mutex
	errs   []error
	midErr error // returned after the first chunk when streaming
	reply  string
	finish string
	tools  []ToolCall // returned with every response
	calls  int
	last   Request
}

func (f *fakeProvider) next(req Request) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.last = req
	if len(f.errs) > 0 {
		e := f.errs[0]
		f.errs = f.errs[1:]
		return e
	}
	return nil
}

func (f *fakeProvider) resp(req Request) Response {
	fin := f.finish
	if fin == "" {
		fin = FinishStop
	}
	return Response{Model: req.Model, Content: f.reply, ToolCalls: f.tools, FinishReason: fin, Usage: Usage{InputTokens: 10, OutputTokens: 5}}
}

func (f *fakeProvider) Complete(_ context.Context, req Request) (Response, error) {
	if err := f.next(req); err != nil {
		return Response{}, err
	}
	return f.resp(req), nil
}

func (f *fakeProvider) Stream(_ context.Context, req Request, emit func(Chunk) error) (Response, error) {
	if err := f.next(req); err != nil {
		return Response{}, err
	}
	for i, w := range strings.SplitAfter(f.reply, " ") {
		if err := emit(Chunk{Delta: w}); err != nil {
			return Response{}, err
		}
		if i == 0 && f.midErr != nil {
			return Response{}, f.midErr
		}
	}
	return f.resp(req), nil
}

func (f *fakeProvider) Calls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}
