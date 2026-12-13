package workload

import "net/http"

// StandIn is the stand-in world for the example: the client to reach it
// with, and the site's key. It exists in the tests alone.
func StandIn() (*http.Client, *Key) {
	s := newStand()
	return s.w.client(), s.shopKey
}
