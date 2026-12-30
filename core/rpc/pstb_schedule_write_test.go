// SPDX-License-Identifier: MIT

package rpc

import (
	"encoding/json"
	"testing"

	"dogego/wallet/pstbrecords"
)

func TestPSTBScheduleFailedCancellation(t *testing.T) {
	dir := t.TempDir()
	file, err := pstbrecords.LoadSchedule(dir)
	if err != nil {
		t.Fatal(err)
	}
	file.Groups["pending"] = &pstbrecords.Group{TxIDs: []string{"pending"}}
	paths := &DataPaths{ChainDataDir: dir, sweeps: &sweepScheduler{file: file}}
	// A different writer replaced the file since this wallet opened it.
	other, err := pstbrecords.LoadSchedule(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := other.Save(pstbrecords.Schedule{}); err != nil {
		t.Fatal(err)
	}
	if _, code, _ := execPSTBSchedule(paths, nil, "cancelpstbschedule", []json.RawMessage{json.RawMessage(`"pending"`)}); code != -4 {
		t.Fatal("reported cancellation without a durable update")
	}
	rows, code, msg := execPSTBSchedule(paths, nil, "listpstbschedules", nil)
	if code != 0 || !paths.sweeps.writeFailed || len(rows.([]any)) != 1 || rows.([]any)[0].(map[string]any)["status"] != "paused: schedule write failed" {
		t.Fatal(rows, msg)
	}
}
