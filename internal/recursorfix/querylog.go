package recursorfix

import (
	"context"
	"errors"
	"fmt"
	"path"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

// queryLogNeed is what the plan changes so the Recursor sends its query logs to NCC.
type queryLogNeed struct {
	// yaml: add a logging.protobuf_servers entry to the Recursor 5 YAML file.
	yaml bool
	// confKey: set lua-config-file to this path in the old-style file (none was set).
	confKey string
	// luaFile gets luaContent (with luaLine added); luaExists says it is already there.
	luaFile, luaLine string
	luaContent       []byte
	luaExists        bool
	warning          string
}

var protobufServerRe = regexp.MustCompile(`(?m)^\s*protobufServer\s*\(`)

// planQueryLog reads where the Recursor sends protobuf query logs now and works out what
// to add so it sends them to o.QueryLog. A Recursor already logging somewhere else is left
// alone (it has a single protobuf logger), with a warning.
func planQueryLog(ctx context.Context, c Conn, f *Facts, cur settings, raw []byte, o Options) (queryLogNeed, error) {
	var n queryLogNeed
	if f.Style == "yaml" {
		servers, err := yamlProtobufServers(raw)
		if err != nil {
			return n, fmt.Errorf("reading %s: %w", f.ConfigFile, err)
		}
		f.QueryLog = servers
		switch {
		case contains(servers, o.QueryLog):
		case len(servers) > 0:
			n.warning = "The Recursor already sends query logs to " + strings.Join(servers, ", ") + ", so NCC leaves that alone. To count lookups in NCC, point logging.protobuf_servers at " + o.QueryLog + " instead."
		default:
			n.yaml = true
		}
		return n, nil
	}

	luaLine := `protobufServer("` + o.QueryLog + `", {logQueries=true, logResponses=false})`
	lua := strings.TrimSpace(cur.values["lua-config-file"])
	if lua != "" && !strings.HasPrefix(lua, "/") {
		lua = path.Join(path.Dir(f.ConfigFile), lua)
	}
	f.LuaConfig = lua
	if lua == "" {
		n.confKey = path.Join(path.Dir(f.ConfigFile), "ncc-querylog.lua")
		n.luaFile, n.luaLine = n.confKey, luaLine
		n.luaContent = []byte("-- Network Control Centre: send DNS query logs to NCC\n" + luaLine + "\n")
		return n, nil
	}
	b, err := c.ReadFile(ctx, lua)
	if err != nil {
		return n, fmt.Errorf("reading %s: %w", lua, err)
	}
	if strings.Contains(string(b), `"`+o.QueryLog+`"`) {
		f.QueryLog = []string{o.QueryLog}
		return n, nil
	}
	if protobufServerRe.Match(b) {
		f.QueryLog = []string{"(set in " + lua + ")"}
		n.warning = "The Recursor's Lua file " + lua + " already sends query logs elsewhere (protobufServer), so NCC leaves it alone. To count lookups in NCC, point it at " + o.QueryLog + " instead."
		return n, nil
	}
	n.luaFile, n.luaLine, n.luaExists = lua, luaLine, true
	n.luaContent = append([]byte(strings.TrimRight(string(b), "\n")+"\n\n-- Network Control Centre: send DNS query logs to NCC\n"), []byte(luaLine+"\n")...)
	return n, nil
}

// contains reports whether list holds s.
func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// yamlProtobufServers lists the addresses in logging.protobuf_servers.
func yamlProtobufServers(b []byte) ([]string, error) {
	var doc struct {
		Logging struct {
			Protobuf []struct {
				Servers []string `yaml:"servers"`
			} `yaml:"protobuf_servers"`
		} `yaml:"logging"`
	}
	if err := yaml.Unmarshal(b, &doc); err != nil {
		return nil, err
	}
	var out []string
	for _, p := range doc.Logging.Protobuf {
		out = append(out, p.Servers...)
	}
	return out, nil
}

// addYAMLProtobuf adds a logging.protobuf_servers entry that sends queries (not answers)
// to addr, keeping the rest of the file.
func addYAMLProtobuf(b []byte, addr string) ([]byte, []string, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(b, &doc); err != nil {
		return nil, nil, err
	}
	if len(doc.Content) == 0 {
		doc = yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode}}}
	}
	root := doc.Content[0]
	if root.Kind != yaml.MappingNode {
		return nil, nil, errors.New("the Recursor's file is not a mapping")
	}
	scalar := func(v, tag string) *yaml.Node { return &yaml.Node{Kind: yaml.ScalarNode, Value: v, Tag: tag} }
	var logging *yaml.Node
	for i := 0; i+1 < len(root.Content); i += 2 {
		if root.Content[i].Value != "logging" {
			continue
		}
		v := root.Content[i+1]
		switch {
		case v.Kind == yaml.MappingNode:
			logging = v
		case isNull(v):
			logging = &yaml.Node{Kind: yaml.MappingNode, HeadComment: v.HeadComment, LineComment: v.LineComment, FootComment: v.FootComment}
			root.Content[i+1] = logging
		default:
			return nil, nil, errors.New("logging in the Recursor's file is not a section")
		}
	}
	if logging == nil {
		logging = &yaml.Node{Kind: yaml.MappingNode}
		root.Content = append(root.Content, scalar("logging", "!!str"), logging)
	}
	entry := &yaml.Node{Kind: yaml.MappingNode, Content: []*yaml.Node{
		scalar("servers", "!!str"), {Kind: yaml.SequenceNode, Style: yaml.FlowStyle, Content: []*yaml.Node{scalar(addr, "!!str")}},
		scalar("logQueries", "!!str"), scalar("true", "!!bool"),
		scalar("logResponses", "!!str"), scalar("false", "!!bool"),
	}}
	var seq *yaml.Node
	for i := 0; i+1 < len(logging.Content); i += 2 {
		if logging.Content[i].Value == "protobuf_servers" {
			v := logging.Content[i+1]
			if v.Kind != yaml.SequenceNode {
				v = &yaml.Node{Kind: yaml.SequenceNode}
				logging.Content[i+1] = v
			}
			seq = v
		}
	}
	if seq == nil {
		seq = &yaml.Node{Kind: yaml.SequenceNode}
		logging.Content = append(logging.Content, scalar("protobuf_servers", "!!str"), seq)
	}
	seq.Content = append(seq.Content, entry)
	out, err := yaml.Marshal(&doc)
	if err != nil {
		return nil, nil, err
	}
	if err := checkYAML(out); err != nil {
		return nil, nil, fmt.Errorf("the new Recursor file would not be valid: %w", err)
	}
	return out, []string{"+ logging.protobuf_servers: [{servers: [" + addr + "], logQueries: true, logResponses: false}]"}, nil
}
