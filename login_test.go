package main

import (
	"bufio"
	"strings"
	"testing"
)

func TestPromptLoginMethod(t *testing.T) {
	tests := []struct {
		name          string
		input         string
		want          idsLoginMethod
		wantQRPrompts int
	}{
		{name: "password", input: "n\n", want: idsLoginPassword},
		{name: "HIT app", input: "Y\n1\n", want: idsLoginQRCode, wantQRPrompts: 1},
		{name: "national identity after invalid input", input: "maybe\nyes\n3\n2\n", want: idsLoginCTDID, wantQRPrompts: 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stdin := bufio.NewReader(strings.NewReader(tt.input + "next\n"))
			var stdout strings.Builder
			got, err := promptLoginMethod(stdin, &stdout)
			if err != nil || got != tt.want {
				t.Fatalf("promptLoginMethod() = %v, %v, want %v, nil", got, err, tt.want)
			}
			output := stdout.String()
			if !strings.HasPrefix(output, "Log in with a QR code?") || strings.Count(output, "QR login method") != tt.wantQRPrompts {
				t.Errorf("unexpected login prompts: %q", output)
			}
			if next, err := stdin.ReadString('\n'); err != nil || next != "next\n" {
				t.Errorf("remaining login input = %q, %v, want %q, nil", next, err, "next\n")
			}
		})
	}
}
