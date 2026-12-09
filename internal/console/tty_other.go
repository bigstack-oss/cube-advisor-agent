//go:build !linux

package console

func newPTYSampler(int) EchoSampler { return unknownSampler{} }
