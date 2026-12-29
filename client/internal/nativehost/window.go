package nativehost

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"davidanastasov.com/signet/dbusapi"

	"davidanastasov.com/signet/client/internal/prompt"
)

// errBack: the user went back from the face check to the accounts.
var errBack = errors.New("back to the accounts")

// window is the extension's own window, or its button's panel, where the user picks
// an account and a method. It sees no secret, so it is not a trust boundary.
type window struct {
	out     io.Writer
	replies <-chan []byte
}

func (w *window) send(q Question) error { return writeMessage(w.out, q) }

// ask sends a Choose or an Offer and waits for the answer.
func (w *window) ask(ctx context.Context, q Question) (Answer, error) {
	if err := w.send(q); err != nil {
		return Answer{}, err
	}

	if q.Offer != nil {
		return w.answer(ctx, *q.Offer)
	}

	return w.answer(ctx, *q.Choose)
}

// related returns the origins that an RP ID's site lists as related. It opens no window.
func (w *window) related(ctx context.Context, rpID string) ([]string, error) {
	if err := w.send(Question{Related: &RelatedRequest{RPID: rpID}}); err != nil {
		return nil, err
	}

	a, err := w.receive(ctx)

	return a.Origins, err
}

func (w *window) receive(ctx context.Context) (a Answer, err error) {
	select {
	case m := <-w.replies:
		if err := json.Unmarshal(m, &a); err != nil {
			return a, fmt.Errorf("%w: %w", errType, err)
		}

		return a, nil
	case <-ctx.Done():
		return a, ctx.Err()
	}
}

// answer waits for an answer to q. Choice is set and in range.
func (w *window) answer(ctx context.Context, q ChooseRequest) (Answer, error) {
	a, err := w.receive(ctx)
	if err != nil {
		return a, err
	}

	switch {
	case a.Back:
		return a, errBack
	case a.Choice == nil:
		return a, prompt.ErrCancelled
	case *a.Choice < 0 || *a.Choice >= len(q.Accounts):
		return a, fmt.Errorf("%w: no account %d", errType, *a.Choice)
	case a.Method == "":
		a.Method = methodPIN
	case a.Method != methodPIN && (a.Method != methodBiometric || !q.Accounts[*a.Choice].Biometric):
		return a, fmt.Errorf("%w: method not offered", errType)
	}

	return a, nil
}

// withoutPIN signs after a biometric check, while the window shows that one is
// running. It returns nil if the PIN is needed after all: the check failed, or
// the user asked for the PIN.
func (h *Host) withoutPIN(ctx context.Context, w *window, q ChooseRequest, request dbusapi.GetAssertionRequest) (*dbusapi.Assertion, error) {
	// A connection of its own: closing it stops the check.
	c, err := h.client()
	if err != nil {
		return nil, err
	}

	defer func() { _ = c.Close() }()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	signed := make(chan *dbusapi.Assertion, 1)
	go func() {
		got, err := c.GetAssertionWithoutPIN(ctx, request)
		if err != nil {
			got = nil
		}

		signed <- got
	}()
	answered := make(chan error, 1)
	go func() {
		_, err := w.answer(ctx, q)
		answered <- err
	}()

	select {
	case got := <-signed:
		if got != nil {
			return got, nil
		}

		if err := ctx.Err(); err != nil {
			return nil, err
		}

		return nil, w.send(Question{Close: true})
	case err := <-answered: // the PIN, back, or closed
		return nil, err
	}
}
