package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"text/tabwriter"

	"github.com/cheirekov/nixagent/internal/hub"
)

// known shows what this computer remembers about the registry. Only a person
// accepts a difference.
func (a app) known(id string, accept, forget bool) error {
	k, ok := a.store.Registry.(*hub.Known)
	if !ok {
		return errors.New("тук няма ключове на администратора, затова няма и познати машини")
	}
	switch {
	case accept && forget:
		return errors.New("посочете само едно от --accept и --forget")
	case forget:
		if id == "" {
			return errors.New("посочете цялото ID на машината")
		}
		return k.Forget(id)
	case accept && id == "":
		n, err := k.AcceptMeeting()
		if err != nil {
			return err
		}
		fmt.Printf("Приети адреси за среща: %s\n", n)
		return nil
	case accept:
		m, err := k.Accept(id)
		if err != nil {
			return err
		}
		fmt.Printf("%s вече е позната с ID %s.\n", m.Ref(), m.ID)
		return nil
	case id != "":
		return errors.New("към ID-то добавете --accept или --forget")
	}
	all, wrong, meeting, err := k.Review()
	if err != nil {
		return err
	}
	return printKnown(os.Stdout, all, wrong, meeting)
}

func printKnown(out io.Writer, all []hub.Machine, wrong []hub.Difference, meeting error) error {
	w := tabwriter.NewWriter(out, 2, 4, 2, ' ', 0)
	fmt.Fprintln(w, "МАШИНА\tID\tПРОЕКТ\tКЛЮЧ\tПОСЛЕДНА ПОРЪЧКА\tПОСЛЕДНО ИЗДАНИЕ")
	for _, m := range all {
		key := "очаква се"
		if len(m.Key) > 0 {
			key = "познат"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%d\t%d\n", m.Ref(), m.ID, m.Project, key, m.NextOrder-1, m.NextRelease-1)
	}
	if err := w.Flush(); err != nil {
		return err
	}
	for _, d := range wrong {
		fmt.Fprintf(out, "! %s (%s): %s\n", d.Machine.Ref(), d.Machine.ID, d.Problem)
	}
	if meeting != nil {
		fmt.Fprintf(out, "! %v\n", meeting)
	}
	if len(wrong) == 0 && meeting == nil {
		fmt.Fprintln(out, "Регистърът показва същото.")
	}
	return nil
}
