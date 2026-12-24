package service

import "testing"

func TestParseProcVmRSS(t *testing.T) {
	cases := []struct {
		name string
		data string
		want int64
	}{
		{
			name: "valid status output",
			data: "Name:\tmihomo\nVmPeak:\t123456 kB\nVmRSS:\t  45678 kB\nThreads:\t12\n",
			want: 45678 * 1024,
		},
		{
			name: "zero value",
			data: "VmRSS:\t0 kB\n",
			want: 0,
		},
		{
			name: "missing field",
			data: "Name:\tmihomo\nVmSize:\t99999 kB\n",
			want: 0,
		},
		{
			name: "invalid non-numeric value",
			data: "VmRSS:\tabc kB\n",
			want: 0,
		},
		{
			name: "negative value",
			data: "VmRSS:\t-10 kB\n",
			want: 0,
		},
		{
			name: "empty value",
			data: "VmRSS:\t\n",
			want: 0,
		},
		{
			name: "empty input",
			data: "",
			want: 0,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := parseProcVmRSS([]byte(tc.data)); got != tc.want {
				t.Fatalf("parseProcVmRSS(%q) = %d, want %d", tc.name, got, tc.want)
			}
		})
	}
}
