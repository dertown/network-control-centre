package assistant

import (
	"context"
	"strings"
	"testing"
)

func TestParseReply(t *testing.T) {
	r := ParseReply("```json\n{\"reply\":\"Done\",\"plan\":{\"summary\":\"s\",\"steps\":[]}}\n```")
	if r.Reply != "Done" || r.Plan == nil || r.Plan.Summary != "s" {
		t.Fatalf("fenced: %+v", r)
	}
	if r := ParseReply(`{"reply":"just words","plan":null}`); r.Plan != nil || r.Reply != "just words" {
		t.Fatalf("question: %+v", r)
	}
	// words with no JSON are a reply that changes nothing
	if r := ParseReply("It is isolated so it can't reach your PCs."); r.Plan != nil || !strings.Contains(r.Reply, "isolated") {
		t.Fatalf("plain: %+v", r)
	}
}

// the plan the model is shown, read back by Check, is the same plan
func TestPlanSurvivesBeingShownToTheModel(t *testing.T) {
	pic := BuildPicture(office())
	plan := &Plan{Status: PlanProposed}
	ans := Baseline(pic)
	plan.Steps, _ = Check(pic, ans)
	back, _ := Check(pic, plan.ToAnswer())
	if kinds(plan.Steps) != kinds(back) || len(plan.Steps) == 0 {
		t.Fatalf("%s != %s", kinds(plan.Steps), kinds(back))
	}
	for i := range back {
		if back[i].Title != plan.Steps[i].Title || back[i].Recommended != plan.Steps[i].Recommended || len(back[i].Clients) != len(plan.Steps[i].Clients) {
			t.Fatalf("step %d: %+v != %+v", i, back[i], plan.Steps[i])
		}
	}
}

func TestDiscuss(t *testing.T) {
	s := newService(t)
	ctx := context.Background()
	pic := BuildPicture(office())
	bin := tool(t, `
in=$(cat)
echo "$in" | grep -q "PERSON'S MESSAGE" || { echo "no prompt" >&2; exit 1; }
if echo "$in" | grep -q '^drop the printer'; then
  echo '{"reply":"Dropped the printer.","plan":{"summary":"No printer.","steps":[]}}'
else
  echo '{"reply":"Because it is isolated.","plan":null}'
fi
`)
	s.Save(ctx, Settings{Kind: KindClaude, Enabled: true, Binary: bin})
	k, _ := KindByID(KindClaude)
	s.SavePasted(ctx, k, "sk-ant-oat01-abcdefghijklmnopqrstuvwxyz")
	plan, err := s.MakePlan(ctx, pic, "", "", "derek")
	if err != nil || len(plan.Steps) == 0 {
		t.Fatalf("plan: %v %+v", err, plan)
	}
	n := len(plan.Steps)

	if err := s.Discuss(ctx, pic, plan, "", "hello", "derek"); err == nil {
		t.Fatal("the rules can't discuss")
	}
	if err := s.Discuss(ctx, pic, plan, KindClaude, "why IoT?", "derek"); err != nil {
		t.Fatal(err)
	}
	if plan.Revision != 0 || len(plan.Steps) != n || len(plan.Chat) != 2 || plan.Chat[1].Text != "Because it is isolated." {
		t.Fatalf("question: %+v", plan.Chat)
	}
	if err := s.Discuss(ctx, pic, plan, KindClaude, "drop the printer and everything else", "derek"); err != nil {
		t.Fatal(err)
	}
	// an empty revised plan is allowed: the person asked for no changes at all
	if plan.Revision != 1 || len(plan.Steps) != 0 || plan.Summary != "No printer." || !plan.Chat[3].Revised || plan.Source != "ai" {
		t.Fatalf("revision: %+v", plan)
	}
	plan.Status = PlanDeployed
	if err := s.Discuss(ctx, pic, plan, KindClaude, "more", "derek"); err != ErrPlanClosed {
		t.Fatalf("deployed plan: %v", err)
	}
	plan.Status = PlanProposed
	if err := s.Discuss(ctx, pic, plan, KindClaude, strings.Repeat("x", MaxChatMessage+1), "derek"); err == nil {
		t.Fatal("long message accepted")
	}
}
