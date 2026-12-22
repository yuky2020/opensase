package edge

import (
	"errors"
	"os"
	"testing"
	"time"
)

// A Read that took a batch from the pump must return when the filter closes before the ack.
func TestFilterReadReturnsOnClose(t *testing.T) {
	f := &Filter{
		inject: make(chan []byte),
		pumpCh: make(chan *readBatch),
		ack:    make(chan struct{}),
		closed: make(chan struct{}),
	}
	done := make(chan error, 1)
	go func() {
		_, err := f.Read([][]byte{make([]byte, 2048)}, []int{0}, 0)
		done <- err
	}()
	f.pumpCh <- &readBatch{} // the pump ends here, before it takes the ack
	close(f.closed)
	select {
	case err := <-done:
		if !errors.Is(err, os.ErrClosed) {
			t.Fatalf("err %v, want os.ErrClosed", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Read hangs after close")
	}
}
