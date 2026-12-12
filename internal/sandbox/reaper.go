package sandbox

import (
	"context"
	"time"
)

// Object is a sandbox object as seen by the cluster API.
type Object struct {
	Kind, Name string
	Labels     map[string]string
	Annots     map[string]string
}

// Cluster is the narrow API the reaper needs; Kube implements it over the REST API (M5).
type Cluster interface {
	List(ctx context.Context, labelKey string) ([]Object, error)
	Delete(ctx context.Context, kind, name string) error
}

// Reap deletes every sandbox object whose deadline has passed, whose deadline is missing or
// unparsable, or whose task is no longer live. It returns how many objects were deleted.
func Reap(ctx context.Context, c Cluster, now time.Time, live func(taskID string) bool) (int, error) {
	objs, err := c.List(ctx, LabelTask)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, o := range objs {
		d, perr := time.Parse(time.RFC3339, o.Annots[AnnotDeadline])
		if perr == nil && now.Before(d) && live(o.Labels[LabelTask]) {
			continue
		}
		if err := c.Delete(ctx, o.Kind, o.Name); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}

// Kill deletes every sandbox object of one task at once (kill switch). It returns how many
// objects were deleted.
func Kill(ctx context.Context, c Cluster, taskID string) (int, error) {
	objs, err := c.List(ctx, LabelTask)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, o := range objs {
		if taskID != "" && o.Labels[LabelTask] != taskID {
			continue
		}
		if err := c.Delete(ctx, o.Kind, o.Name); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}
