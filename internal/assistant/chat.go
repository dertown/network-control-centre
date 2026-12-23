package assistant

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Limits for the conversation about a plan.
const (
	MaxChatMessage = 2000
	maxChatKept    = 40 // messages stored with the plan
	maxChatSent    = 12 // newest messages the model is shown
)

// ChatMessage is one turn of the conversation about a plan.
type ChatMessage struct {
	Role string    `json:"role"` // user | assistant
	Text string    `json:"text"`
	By   string    `json:"by,omitempty"`
	At   time.Time `json:"at"`
	// Revised is set on an assistant message that changed the plan; Revision is the plan's
	// revision after it.
	Revised  bool `json:"revised,omitempty"`
	Revision int  `json:"revision,omitempty"`
}

// Reply is what the model answers in a conversation: words for the person and, only when the
// person asked for a change, the whole revised plan.
type Reply struct {
	Reply string  `json:"reply"`
	Plan  *Answer `json:"plan"`
}

// ErrPlanClosed is returned when a plan can no longer be discussed.
var ErrPlanClosed = errors.New("only a plan that has not been deployed can be discussed")

// ToAnswer turns the plan's steps back into the shape the model writes, so the model can be
// shown the current plan and send back a revised one.
func (p *Plan) ToAnswer() Answer {
	a := Answer{Summary: p.Summary, Notes: append([]string{}, p.Notes...), Steps: []AnswerStep{}}
	for _, st := range p.Steps {
		rec := st.Recommended
		as := AnswerStep{Kind: st.Kind, RouterID: st.RouterID, DNSServerID: st.DNSServerID, Why: st.Why, Recommended: &rec}
		switch st.Kind {
		case StepCreateVLAN:
			if n := st.Network; n != nil {
				iso, net := n.Isolated, n.InternetAccess
				as.Name, as.VLAN, as.Gateway, as.Isolated, as.Internet = n.Name, n.VLAN, n.Gateway, &iso, &net
			}
		case StepMove:
			as.Network = st.NetworkName
			for _, c := range st.Clients {
				if !c.AlongWith {
					as.MACs = append(as.MACs, c.MAC)
				}
			}
		case StepAssignZone:
			as.Network, as.Zone = st.NetworkName, st.Zone
		case StepCreateZone:
			as.Zone = st.Zone
		case StepNetworkZone:
			as.Network, as.ToZone = st.NetworkName, st.ToZone
		case StepFirewallChange:
			as.Change = st.Change
		case StepDeleteNetwork:
			as.Network = st.NetworkName
		case StepDHCPDNS:
			as.Network = st.NetworkName
		case StepFirewallPolicy:
			if st.Policy != nil {
				as.Name, as.Action, as.Protocol, as.Port = st.Policy.Name, st.Policy.Action, st.Policy.Protocol, st.Policy.DestPort
			}
			as.FromZone, as.ToZone = st.FromZone, st.ToZone
		}
		a.Steps = append(a.Steps, as)
	}
	return a
}

// ChatPrompt is what the model is asked when a person talks about a plan.
func ChatPrompt(p *Picture, plan *Plan, message string) (string, error) {
	pic, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	cur, _ := json.Marshal(plan.ToAnswer())
	var b strings.Builder
	b.WriteString(`You are the network assistant inside NCC, a network control centre for a small company or home network.
You proposed the plan in PLAN. A person is now talking with you about it before deciding whether to deploy it. NCC shows your plan, with each step checked against the network; nothing is applied until the person picks steps and confirms, and nothing in this conversation applies anything.

Do what the person's last message asks:
- A question about the plan or the network: answer it plainly, in a few sentences a non-expert understands, using only facts in NETWORK and PLAN. Say so when you don't know. Leave "plan" null.
- A request to change the plan (add, remove or change steps, other names, VLANs, addresses, devices, zones): send back the complete revised plan in "plan", with every step that stays as well as the changed ones, and say in "reply" what you changed and why. Steps are numbered from 1 in the order of PLAN.
- If the request is a bad idea or impossible, say so in "reply", keep "plan" null, and offer the nearest thing that works.

`)
	b.WriteString(planRules)
	b.WriteString(`Answer with only one JSON object, no prose and no code fences:
{"reply":"what you say to the person","plan":null}
or, when you changed the plan:
{"reply":"what you changed","plan":{"summary":"one or two sentences","notes":["..."],"steps":[...]}}

GOAL:
`)
	b.WriteString(cmp.Or(plan.Goal, "Make the network safer: put IoT devices on their own VLAN, put internet-facing devices in a DMZ, and give each network a DNS zone."))
	b.WriteString("\n\nNETWORK:\n")
	b.Write(pic)
	b.WriteString("\n\nPLAN:\n")
	b.Write(cur)
	b.WriteString("\n")
	// show a step's problem the way the person sees it, so questions about it can be answered
	var probs []string
	for i, st := range plan.Steps {
		if st.Problem != "" {
			probs = append(probs, fmt.Sprintf("step %d can't be applied: %s", i+1, st.Problem))
		}
		for _, w := range st.Warnings {
			probs = append(probs, fmt.Sprintf("step %d warning shown to the person: %s", i+1, w))
		}
	}
	if len(probs) > 0 {
		b.WriteString("\nWHAT NCC'S CHECKS SAID ABOUT THE STEPS:\n- " + strings.Join(probs, "\n- ") + "\n")
	}
	b.WriteString("\nCONVERSATION SO FAR:\n")
	hist := plan.Chat
	if len(hist) > maxChatSent {
		hist = hist[len(hist)-maxChatSent:]
	}
	for _, m := range hist {
		who := "Person"
		if m.Role == "assistant" {
			who = "You"
		}
		b.WriteString(who + ": " + m.Text + "\n")
	}
	b.WriteString("\nPERSON'S MESSAGE:\n" + message + "\n")
	return b.String(), nil
}

// ParseReply reads the model's answer to a conversation turn. An answer that is not JSON is
// taken as a plain reply that changes nothing.
func ParseReply(text string) Reply {
	s := strings.TrimSpace(text)
	if m := fenceRe.FindStringSubmatch(s); m != nil {
		s = m[1]
	}
	if i, j := strings.Index(s, "{"), strings.LastIndex(s, "}"); i >= 0 && j > i {
		var r Reply
		if err := json.Unmarshal([]byte(s[i:j+1]), &r); err == nil && (strings.TrimSpace(r.Reply) != "" || r.Plan != nil) {
			if r.Plan != nil && len(r.Plan.Steps) > 60 {
				r.Plan = nil
				r.Reply += "\n\n(That change had too many steps, so the plan was left as it was.)"
			}
			return r
		}
	}
	return Reply{Reply: strings.TrimSpace(text)}
}

// Discuss adds the person's message to the plan, asks the model and records its answer. When
// the model sends back a revised plan, every step is checked against the network again, the
// plan's steps are replaced and its revision goes up. It changes plan in memory only; the
// caller saves it. Nothing is ever deployed from here.
func (s *Service) Discuss(ctx context.Context, p *Picture, plan *Plan, provider, message, by string) error {
	message = strings.TrimSpace(message)
	switch {
	case plan.Status != PlanProposed:
		return ErrPlanClosed
	case message == "":
		return errors.New("write a message first")
	case len(message) > MaxChatMessage:
		return fmt.Errorf("keep the message under %d characters", MaxChatMessage)
	case provider == "":
		return errors.New("choose an AI model to talk to; NCC's rules can't discuss a plan")
	}
	st, err := s.Get(ctx, provider)
	if err != nil {
		return err
	}
	k, err := KindByID(provider)
	if err != nil {
		return err
	}
	prompt, err := ChatPrompt(p, plan, message)
	if err != nil {
		return err
	}
	text, err := s.Ask(ctx, provider, prompt)
	if err != nil {
		return err
	}
	rep := ParseReply(text)
	now := time.Now().UTC()
	plan.Chat = append(plan.Chat, ChatMessage{Role: "user", Text: message, By: by, At: now})
	out := ChatMessage{Role: "assistant", Text: strings.TrimSpace(rep.Reply), At: now}
	if rep.Plan != nil {
		steps, notes := Check(p, *rep.Plan)
		if len(steps) == 0 && len(rep.Plan.Steps) > 0 {
			out.Text += "\n\n(None of the steps in that change matched the network, so the plan was left as it was.)"
		} else {
			plan.Steps = steps
			if plan.Steps == nil {
				plan.Steps = []Step{}
			}
			plan.Notes = []string{}
			for _, n := range rep.Plan.Notes {
				if n = strings.TrimSpace(n); n != "" {
					plan.Notes = append(plan.Notes, n)
				}
			}
			plan.Notes = append(plan.Notes, notes...)
			if sum := strings.TrimSpace(rep.Plan.Summary); sum != "" {
				plan.Summary = sum
			}
			plan.Revision++
			plan.Source, plan.AIError, plan.Provider = "ai", "", provider
			plan.Model = cmp.Or(st.Model, k.DefaultModel)
			out.Revised, out.Revision = true, plan.Revision
		}
	}
	if out.Text == "" {
		out.Text = "Done."
	}
	plan.Chat = append(plan.Chat, out)
	if len(plan.Chat) > maxChatKept {
		plan.Chat = plan.Chat[len(plan.Chat)-maxChatKept:]
	}
	return nil
}
