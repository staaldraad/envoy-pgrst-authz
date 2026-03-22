package policyengine

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"

	auth_pb "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	"github.com/open-policy-agent/opa/ast"
	"github.com/open-policy-agent/opa/types"
	"github.com/open-policy-agent/opa/v1/rego"
)

type OpaEngine struct {
	preparedQuery rego.PreparedEvalQuery
}

func (oe *OpaEngine) Init(config PoliceEngineConfig) error {
	return nil
}

func (oe *OpaEngine) AuthzRequest(ctx context.Context, request *auth_pb.CheckRequest, hmacSecret []byte) (ok bool, err error) {
	fmt.Println("incomming request")
	parsedInput := parsePath(hmacSecret, request.Attributes.Request)
	b, _ := json.MarshalIndent(parsedInput, "", "  ")
	fmt.Println(string(b))
	rs, err := oe.preparedQuery.Eval(ctx, rego.EvalInput(parsedInput))
	if err != nil {
		fmt.Println(err)
		return false, fmt.Errorf("request not allowed by exception")
	}

	if rs[0].Expressions[0].Value == false {
		fmt.Println("blocked request by policy")
		return false, nil
	}
	fmt.Println("request allowed")
	return true, nil
}

func (oe *OpaEngine) LoadPolicy(rawPolicy []byte) (err error) {
	ctx := context.Background()
	r := rego.New(
		rego.Query("data.authz.allow"),
		rego.Module("authz.rego", string(rawPolicy)),
		rego.Function4(&rego.Function{
			Name:             "pg.get",
			Decl:             types.NewFunction(types.Args(types.S, types.S, types.S, types.S), types.A),
			Memoize:          true,
			Nondeterministic: true,
		}, getField),
	)
	// Prepare for evaluation
	pq, err := r.PrepareForEval(ctx)
	if err != nil {
		return err
	}
	oe.preparedQuery = pq
	return nil
}

func getField(bctx rego.BuiltinContext, a, b, c, d *ast.Term) (*ast.Term, error) {
	var table, column string
	var s, value string

	if err := ast.As(a.Value, &table); err != nil {
		return nil, err
	} else if err := ast.As(b.Value, &column); err != nil {
		return nil, err
	} else if err := ast.As(c.Value, &s); err != nil {
		return nil, err
	} else if err := ast.As(d.Value, &value); err != nil {
		return nil, err
	}

	req, err := http.NewRequest("GET", fmt.Sprintf("http://localhost:3000/%v?select=%v&%v=eq.%v", table, column, s, value), nil)
	if err != nil {
		return nil, err
	}

	resp, err := http.DefaultClient.Do(req.WithContext(bctx.Context))
	if err != nil {
		return nil, err
	}

	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf(resp.Status)
	}

	v, err := ast.ValueFromReader(resp.Body)
	if err != nil {
		return nil, err
	}
	fmt.Printf("res: %v\n", v)

	return ast.NewTerm(v), nil
}
