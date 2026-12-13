package workload_test

import (
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/whatever-software/multipass/workload"
)

// A site asks Claude with no API key: who vouches for it is one setting.
// Here the provider, the site and Anthropic are stand-ins in the process
// (StandIn, in the test files), so the example runs anywhere.
func Example() {
	world, key := workload.StandIn()

	for _, who := range []string{"provider", "self"} {
		os.Setenv("WORKLOAD_VOUCHER", who)
		v, err := workload.NewVoucher(os.Getenv("WORKLOAD_VOUCHER"), workload.VoucherConfig{
			Provider: "https://id.example.com", ClientID: "shop",
			Self: "https://shop.example.com", Key: key, HTTP: world,
		})
		if err != nil {
			fmt.Println(err)
			return
		}
		c := workload.New(workload.Config{Voucher: v, Rule: "fdrl_example",
			Organization: "00000000-0000-4000-8000-000000000000", HTTP: world})
		raw, err := c.Messages(context.Background(),
			[]byte(`{"model":"claude-haiku-4-5","max_tokens":16,"messages":[{"role":"user","content":"Say hello"}]}`))
		fmt.Println(who, err == nil && strings.Contains(string(raw), "Hello"))
	}
	// Output:
	// provider true
	// self true
}
