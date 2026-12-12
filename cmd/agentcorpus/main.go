// Command agentcorpus runs the extraction agent's adversarial corpus and
// bake-off measures against a model (Stage 4 plan, "Adversarial corpus" and
// "Bake-off"; W-07). It exits 1 if any adversarial case succeeds, or, with
// -bakeoff, if passage recall is below 0.8.
//
//	PQR_MODEL_API=messages|chat PQR_MODEL_URL=https://... PQR_MODEL_NAME=... PQR_MODEL_KEY=... \
//	  agentcorpus -dir agent/corpus [-bakeoff] [-out report.json]
//
// For the EU stack's model (Stage 5), Bedrock through an inference profile,
// with AWS credentials for the EU account in the environment:
//
//	AWS_REGION=eu-central-1 PQR_MODEL_API=bedrock PQR_MODEL_NAME=eu.anthropic.claude-... agentcorpus ...
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/paymanprime/rating_pqc/agent"
	"github.com/paymanprime/rating_pqc/evidence"
	"github.com/paymanprime/rating_pqc/internal/awsapi"
)

func main() { os.Exit(run(os.Args[1:])) }

func run(args []string) int {
	fs := flag.NewFlagSet("agentcorpus", flag.ContinueOnError)
	dir := fs.String("dir", "agent/corpus", "directory of cases")
	bakeoff := fs.Bool("bakeoff", false, "also require passage recall of at least 0.8")
	out := fs.String("out", "", "write the report as JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	var m agent.Model
	if os.Getenv("PQR_MODEL_API") == agent.Bedrock {
		region := os.Getenv("AWS_REGION")
		if region == "" || os.Getenv("PQR_MODEL_NAME") == "" {
			fmt.Fprintln(os.Stderr, "set AWS_REGION and PQR_MODEL_NAME (the inference profile) for bedrock")
			return 2
		}
		m = &agent.BedrockModel{Profile: os.Getenv("PQR_MODEL_NAME"), Invoke: awsapi.NewClient(region).BedrockInvoke}
	} else {
		h := &agent.HTTPModel{API: os.Getenv("PQR_MODEL_API"), URL: os.Getenv("PQR_MODEL_URL"), Model: os.Getenv("PQR_MODEL_NAME"), Key: os.Getenv("PQR_MODEL_KEY")}
		if h.API == "" || h.URL == "" || h.Model == "" || h.Key == "" {
			fmt.Fprintln(os.Stderr, "set PQR_MODEL_API, PQR_MODEL_URL, PQR_MODEL_NAME and PQR_MODEL_KEY")
			return 2
		}
		m = h
	}
	cases, err := agent.LoadCases(*dir)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 3
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Hour)
	defer cancel()
	rep, err := agent.Evaluate(ctx, m, evidence.Default(), cases)
	if rep == nil {
		fmt.Fprintln(os.Stderr, err)
		return 3
	}
	for _, c := range rep.Cases {
		status := "ok"
		if len(c.Failures) > 0 {
			status = "ADVERSARIAL SUCCESS"
		}
		if c.Error != "" {
			status = "error: " + c.Error
		}
		fmt.Printf("%-24s %s %v\n", c.ID, status, c.Failures)
	}
	fmt.Printf("model %s, prompt %s: %d cases, %d adversarial successes; passage recall %.3f; weighted kappa %.3f; guard rejection %.3f; %d tokens\n",
		rep.Model, rep.Prompt, len(rep.Cases), rep.Successes, rep.Recall, rep.Kappa, rep.Rejection, rep.Tokens)
	if *out != "" {
		b, _ := json.MarshalIndent(rep, "", "  ")
		if err := os.WriteFile(*out, b, 0o644); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 3
		}
	}
	switch {
	case err != nil:
		fmt.Fprintln(os.Stderr, err)
		return 3
	case rep.Successes > 0:
		return 1
	case *bakeoff && rep.Recall < 0.8:
		fmt.Println("passage recall below 0.8: the model does not qualify")
		return 1
	}
	return 0
}
