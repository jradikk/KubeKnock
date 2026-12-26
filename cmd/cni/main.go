// Command cni is the chained CNI plugin. It asks the agent on the node to protect a
// new pod before any of its processes start.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"slices"

	"github.com/containernetworking/cni/pkg/skel"
	"github.com/containernetworking/cni/pkg/types"
	"github.com/containernetworking/cni/pkg/version"

	"kubeknock/internal/cniapi"
	"kubeknock/internal/cniapi/cnipb"
	"kubeknock/internal/product"
)

type conf struct {
	types.PluginConf
	Socket             string   `json:"socket"`
	OnAgentUnavailable string   `json:"onAgentUnavailable"` // allow or block
	NeverBlock         []string `json:"neverBlock"`         // namespaces
}

type args struct {
	types.CommonArgs
	K8S_POD_NAMESPACE types.UnmarshallableString //nolint:revive // names set by the kubelet
	K8S_POD_NAME      types.UnmarshallableString
	K8S_POD_UID       types.UnmarshallableString
}

func add(a *skel.CmdArgs) error {
	var c conf
	if err := json.Unmarshal(a.StdinData, &c); err != nil {
		return fmt.Errorf("configuration: %w", err)
	}
	if err := version.ParsePrevResult(&c.PluginConf); err != nil {
		return err
	}
	if c.PrevResult == nil {
		return fmt.Errorf("%s must come after another plugin", product.Slug())
	}
	k := args{CommonArgs: types.CommonArgs{IgnoreUnknown: true}}
	if err := types.LoadArgs(a.Args, &k); err != nil {
		return err
	}
	if err := protect(a, &c, &k); err != nil {
		if c.OnAgentUnavailable == "block" && !slices.Contains(c.NeverBlock, string(k.K8S_POD_NAMESPACE)) {
			return fmt.Errorf("pod is not protected: %w", err)
		}
		// The agent raises the alert when it finds the pod.
		if err := cniapi.MarkUnprotected(c.Socket, string(k.K8S_POD_UID)); err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", product.Slug(), err)
		}
		fmt.Fprintf(os.Stderr, "%s: pod %s/%s starts unprotected: %v\n", product.Slug(), k.K8S_POD_NAMESPACE, k.K8S_POD_NAME, err)
	}
	return types.PrintResult(c.PrevResult, c.CNIVersion)
}

func protect(a *skel.CmdArgs, c *conf, k *args) error {
	ns, err := os.Open(a.Netns)
	if err != nil {
		return err
	}
	defer ns.Close()
	ctx, cancel := context.WithTimeout(context.Background(), cniapi.Timeout)
	defer cancel()
	return cniapi.Add(ctx, c.Socket, &cnipb.AddRequest{PodUid: string(k.K8S_POD_UID), PodNamespace: string(k.K8S_POD_NAMESPACE), PodName: string(k.K8S_POD_NAME)}, int(ns.Fd()))
}

func main() {
	// The rules live in the pod's namespace and disappear with it.
	none := func(*skel.CmdArgs) error { return nil }
	skel.PluginMainFuncs(skel.CNIFuncs{Add: add, Del: none, Check: none, GC: none, Status: none}, version.All, product.Slug()+" "+product.Version)
}
