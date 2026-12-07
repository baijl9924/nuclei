package templates

import (
	"context"
	"io"
	nethttp "net/http"
	"net/http/httptest"
	"testing"

	"github.com/projectdiscovery/hmap/store/hybrid"
	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/input"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/variables"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/dns"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/http"
	"github.com/projectdiscovery/nuclei/v3/pkg/scan"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates/types"
	"github.com/projectdiscovery/nuclei/v3/pkg/tmplexec"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils"
	"github.com/stretchr/testify/require"
)

func TestClusterTemplates(t *testing.T) {
	// state of whether template is flow or multiprotocol is stored in executerOptions i.e why we need to pass it
	execOptions := testutils.NewMockExecuterOptions(testutils.DefaultOptions, &testutils.TemplateInfo{
		ID:   "templateID",
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "test"},
	})
	t.Run("http-cluster-get", func(t *testing.T) {
		tp1 := &Template{Path: "first.yaml", RequestsHTTP: []*http.Request{{Path: []string{"{{BaseURL}}"}}}}
		tp2 := &Template{Path: "second.yaml", RequestsHTTP: []*http.Request{{Path: []string{"{{BaseURL}}"}}}}
		tp1.Options = execOptions
		tp2.Options = execOptions
		tpls := []*Template{tp1, tp2}
		// cluster 0
		expected := []*Template{tp1, tp2}
		got := Cluster(tpls)[0]
		require.ElementsMatchf(t, expected, got, "different %v %v", len(expected), len(got))
	})
	t.Run("no-http-cluster", func(t *testing.T) {
		tp1 := &Template{Path: "first.yaml", RequestsHTTP: []*http.Request{{Path: []string{"{{BaseURL}}/random"}}}}
		tp2 := &Template{Path: "second.yaml", RequestsHTTP: []*http.Request{{Path: []string{"{{BaseURL}}/another"}}}}
		tp1.Options = execOptions
		tp2.Options = execOptions
		tpls := []*Template{tp1, tp2}
		expected := [][]*Template{{tp1}, {tp2}}
		got := Cluster(tpls)
		require.ElementsMatch(t, expected, got)
	})
	// A cluster shares one event that holds the first template's variables and
	// extracted values, so a template with info placeholders runs on its own,
	// even next to one with the same variables.
	t.Run("no-cluster-with-info-placeholders", func(t *testing.T) {
		withVariables := func(path, product string) *Template {
			vars := variables.Variable{InsertionOrderedStringMap: *utils.NewEmptyInsertionOrderedStringMap(1)}
			vars.Set("product", product)
			tp := &Template{
				Path:         path,
				RequestsHTTP: []*http.Request{{Path: []string{"{{BaseURL}}"}}},
				Info:         model.Info{Description: "{{product}} panel exposed"},
				Variables:    vars,
			}
			tp.Options = execOptions
			return tp
		}
		grafana := withVariables("grafana.yaml", "Grafana")
		alsoGrafana := withVariables("also-grafana.yaml", "Grafana")
		static := &Template{Path: "static.yaml", RequestsHTTP: []*http.Request{{Path: []string{"{{BaseURL}}"}}}}
		alsoStatic := &Template{Path: "also-static.yaml", RequestsHTTP: []*http.Request{{Path: []string{"{{BaseURL}}"}}}}
		static.Options = execOptions
		alsoStatic.Options = execOptions

		got := Cluster([]*Template{grafana, alsoGrafana, static, alsoStatic})
		require.ElementsMatch(t, [][]*Template{{grafana}, {alsoGrafana}, {static, alsoStatic}}, got)
	})
	t.Run("no-cluster-with-variables-constants-selfcontained-signature", func(t *testing.T) {
		withVar := func(path, val string) *Template {
			vars := variables.Variable{InsertionOrderedStringMap: *utils.NewEmptyInsertionOrderedStringMap(1)}
			vars.Set("p", val)
			tp := &Template{Path: path, RequestsHTTP: []*http.Request{{Path: []string{"{{BaseURL}}/{{p}}"}}}, Variables: vars}
			tp.Options = execOptions
			return tp
		}
		one, two := withVar("one.yaml", "one"), withVar("two.yaml", "two")
		const1 := &Template{Path: "c1.yaml", RequestsHTTP: []*http.Request{{Path: []string{"{{BaseURL}}/{{c}}"}}}, Constants: map[string]interface{}{"c": "one"}}
		const2 := &Template{Path: "c2.yaml", RequestsHTTP: []*http.Request{{Path: []string{"{{BaseURL}}/{{c}}"}}}, Constants: map[string]interface{}{"c": "two"}}
		sc1 := &Template{Path: "sc1.yaml", SelfContained: true, RequestsHTTP: []*http.Request{{Path: []string{"https://example.com"}}}}
		sc2 := &Template{Path: "sc2.yaml", SelfContained: true, RequestsHTTP: []*http.Request{{Path: []string{"https://example.com"}}}}
		sig1 := &Template{Path: "sig1.yaml", Signature: http.SignatureTypeHolder{Value: http.AWSSignature}, RequestsHTTP: []*http.Request{{Path: []string{"{{BaseURL}}"}}}}
		sig2 := &Template{Path: "sig2.yaml", Signature: http.SignatureTypeHolder{Value: http.AWSSignature}, RequestsHTTP: []*http.Request{{Path: []string{"{{BaseURL}}"}}}}
		plain1 := &Template{Path: "plain1.yaml", RequestsHTTP: []*http.Request{{Path: []string{"{{BaseURL}}/{{p}}"}}}}
		plain2 := &Template{Path: "plain2.yaml", RequestsHTTP: []*http.Request{{Path: []string{"{{BaseURL}}/{{p}}"}}}}
		for _, tp := range []*Template{const1, const2, sc1, sc2, sig1, sig2, plain1, plain2} {
			tp.Options = execOptions
		}
		got := Cluster([]*Template{one, two, const1, const2, sc1, sc2, sig1, sig2, plain1, plain2})
		require.ElementsMatch(t, [][]*Template{{one}, {two}, {const1}, {const2}, {sc1}, {sc2}, {sig1}, {sig2}, {plain1, plain2}}, got)
	})
	// Go ranges over maps in random order; clusters come out in the order
	// their request was first seen, the same on every run.
	t.Run("clusters-in-first-seen-order", func(t *testing.T) {
		paths := []string{"/a", "/b", "/c", "/d", "/e", "/f", "/g", "/h"}
		var tpls []*Template
		for _, path := range paths {
			for _, name := range []string{"first", "second"} {
				tp := &Template{Path: name + path + ".yaml", RequestsHTTP: []*http.Request{{Path: []string{"{{BaseURL}}" + path}}}}
				tp.Options = execOptions
				tpls = append(tpls, tp)
			}
		}
		for range 20 {
			got := Cluster(tpls)
			require.Len(t, got, len(paths))
			for i, cluster := range got {
				require.Equal(t, []*Template{tpls[2*i], tpls[2*i+1]}, cluster)
			}
		}
	})
	t.Run("dns-cluster", func(t *testing.T) {
		tp1 := &Template{Path: "first.yaml", RequestsDNS: []*dns.Request{{Name: "{{Hostname}}"}}}
		tp2 := &Template{Path: "second.yaml", RequestsDNS: []*dns.Request{{Name: "{{Hostname}}"}}}
		tp1.Options = execOptions
		tp2.Options = execOptions
		tpls := []*Template{tp1, tp2}
		// cluster 0
		expected := []*Template{tp1, tp2}
		got := Cluster(tpls)[0]
		require.ElementsMatch(t, got, expected)
	})
}

// A cluster sends its first member's request for every member, so a race block
// would force its race_count on the others, or lose it to a plain one (#8280).
//
//nolint:exhaustruct,exhaustruct_v5,paralleltest // fixtures keep zero-value defaults; testutils state is shared
func TestClusterTemplatesRaceBlocksRunOnTheirOwn(t *testing.T) {
	execOptions := testutils.NewMockExecuterOptions(testutils.DefaultOptions, &testutils.TemplateInfo{
		ID:   "templateID",
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "test"},
	})
	member := func(path string, race bool, count int) *Template {
		tmpl := &Template{Path: path, RequestsHTTP: []*http.Request{{
			Path:               []string{"{{BaseURL}}/same"},
			Race:               race,
			RaceNumberRequests: count,
		}}}
		tmpl.Options = execOptions

		return tmpl
	}
	plain, otherPlain := member("a-plain.yaml", false, 0), member("b-plain.yaml", false, 0)
	race, otherRace := member("c-race.yaml", true, 5), member("d-race.yaml", true, 3)
	// without race_count the block runs as any other
	raceOnly := member("e-race-only.yaml", true, 0)
	// clusters lists each cluster's template paths, so a failure prints names
	// and not whole templates
	clusters := func(members ...*Template) [][]string {
		clustered := Cluster(members)
		got := make([][]string, 0, len(clustered))

		for _, cluster := range clustered {
			paths := make([]string, 0, len(cluster))
			for _, tmpl := range cluster {
				paths = append(paths, tmpl.Path)
			}

			got = append(got, paths)
		}

		return got
	}

	require.ElementsMatch(t, [][]string{{race.Path}, {plain.Path}}, clusters(race, plain), "race with plain")
	require.ElementsMatch(t, [][]string{{race.Path}, {otherRace.Path}}, clusters(race, otherRace), "two race")
	require.ElementsMatch(t, [][]string{{plain.Path, otherPlain.Path}}, clusters(plain, otherPlain), "two plain")
	require.ElementsMatch(t, [][]string{{plain.Path, raceOnly.Path}}, clusters(plain, raceOnly), "no race_count")
}

func TestClusterTemplatesVariablesRunIndependently(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	testutils.Init(options)

	var hits []string
	ts := httptest.NewServer(nethttp.HandlerFunc(func(w nethttp.ResponseWriter, r *nethttp.Request) {
		hits = append(hits, r.URL.Path)
		switch r.URL.Path {
		case "/one":
			_, _ = io.WriteString(w, "BODY-ONE")
		case "/two":
			_, _ = io.WriteString(w, "BODY-TWO")
		}
	}))
	t.Cleanup(ts.Close)

	matched := make(map[string]bool)
	writer := testutils.NewMockOutputWriter(options.OmitTemplate)
	writer.WriteCallback = func(event *output.ResultEvent) {
		matched[event.TemplateID] = true
	}

	info := model.Info{SeverityHolder: severity.Holder{Severity: severity.Info}, Name: "cluster-vars"}
	newTemplate := func(id, varPath, word string) *Template {
		vars := variables.Variable{InsertionOrderedStringMap: *utils.NewEmptyInsertionOrderedStringMap(1)}
		vars.Set("p", varPath)

		execOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: id, Info: info})
		execOpts.Output = writer
		execOpts.Variables = vars

		req := &http.Request{
			Method: http.HTTPMethodTypeHolder{MethodType: http.HTTPGet},
			Path:   []string{"{{BaseURL}}/{{p}}"},
			Operators: operators.Operators{Matchers: []*matchers.Matcher{{
				Part:  "body",
				Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
				Words: []string{word},
			}}},
		}
		require.NoError(t, req.Compile(execOpts))

		executer, err := tmplexec.NewTemplateExecuter([]protocols.Request{req}, execOpts)
		require.NoError(t, err)
		require.NoError(t, executer.Compile())

		tmpl := &Template{
			ID:           id,
			Info:         info,
			Variables:    vars,
			RequestsHTTP: []*http.Request{req},
			Executer:     executer,
		}
		tmpl.Options = execOpts
		return tmpl
	}

	t1 := newTemplate("var-one", "one", "BODY-ONE")
	t2 := newTemplate("var-two", "two", "BODY-TWO")

	callerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "caller", Info: info})
	final, count, _ := ClusterTemplates([]*Template{t1, t2}, callerOpts)
	require.Zero(t, count, "templates with variables must not be clustered")
	require.Len(t, final, 2)

	for _, tmpl := range final {
		in := contextargs.NewWithInput(context.Background(), ts.URL)
		_, err := tmpl.Executer.Execute(scan.NewScanContext(context.Background(), in))
		require.NoError(t, err)
	}
	require.ElementsMatch(t, []string{"/one", "/two"}, hits)
	require.True(t, matched["var-one"])
	require.True(t, matched["var-two"])
}

func TestClusterTemplatesDoesNotMutateCallerOptions(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	testutils.Init(options)

	info := model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "cluster-opts"}
	callerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "caller-original", Info: info})

	newTemplate := func(id, path string) *Template {
		tplOpts := callerOpts.Copy()
		tplOpts.TemplateID = id
		req := &http.Request{
			Method: http.HTTPMethodTypeHolder{MethodType: http.HTTPGet},
			Path:   []string{"{{BaseURL}}" + path},
		}
		require.NoError(t, req.Compile(tplOpts))
		tmpl := &Template{ID: id, Info: info, RequestsHTTP: []*http.Request{req}}
		tmpl.Options = tplOpts
		return tmpl
	}

	tpls := []*Template{
		newTemplate("a1", "/a"),
		newTemplate("a2", "/a"),
		newTemplate("b1", "/b"),
		newTemplate("b2", "/b"),
	}

	final, count, _ := ClusterTemplates(tpls, callerOpts)
	require.Equal(t, 4, count)
	require.Len(t, final, 2)
	require.Equal(t, "caller-original", callerOpts.TemplateID, "caller ExecutorOptions must not be mutated")

	execA, ok := final[0].Executer.(*ClusterExecuter)
	require.True(t, ok)
	execB, ok := final[1].Executer.(*ClusterExecuter)
	require.True(t, ok)
	require.Equal(t, final[0].ID, execA.options.TemplateID)
	require.Equal(t, final[1].ID, execB.options.TemplateID)
	require.NotEqual(t, execA.options.TemplateID, execB.options.TemplateID)
}

type stubClusterRequest struct {
	protocols.Request
	called int
}

func (s *stubClusterRequest) ExecuteWithResults(*contextargs.Context, output.InternalEvent, output.InternalEvent, protocols.OutputEventCallback) error {
	s.called++
	return nil
}

func TestClusterExecuterTransformPinnedEmptySkipsExecution(t *testing.T) {
	hm, err := hybrid.New(hybrid.DefaultDiskOptions)
	require.NoError(t, err)
	t.Cleanup(func() { _ = hm.Close() })
	require.NoError(t, hm.Set(input.ProbeKey("unprobed.test", ""), []byte("")))

	stub := &stubClusterRequest{}
	executer := &ClusterExecuter{
		requests:     stub,
		templateType: types.HTTPProtocol,
		operators: []*clusteredOperator{{
			templateID: "tpl-1",
			operator:   &operators.Operators{},
		}},
		options: &protocols.ExecutorOptions{
			Options:     testutils.DefaultOptions.Copy(),
			InputHelper: &input.Helper{InputsHTTP: hm},
		},
	}

	ctx1 := scan.NewScanContext(context.Background(), contextargs.NewWithInput(context.Background(), "unprobed.test"))
	matched, err := executer.Execute(ctx1)
	require.NoError(t, err)
	require.False(t, matched)
	require.Zero(t, stub.called, "Execute must skip when TransformPinned returns empty input")

	ctx2 := scan.NewScanContext(context.Background(), contextargs.NewWithInput(context.Background(), "unprobed.test"))
	results, err := executer.ExecuteWithResults(ctx2)
	require.NoError(t, err)
	require.Empty(t, results)
	require.Zero(t, stub.called, "ExecuteWithResults must skip when TransformPinned returns empty input")
}
