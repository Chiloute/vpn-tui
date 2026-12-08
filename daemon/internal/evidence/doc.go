// Package evidence records engagement evidence: tcpdump captures of scope and blocked traffic
// (capture.go), then sealing and flow logs (other files).
// The daemon never parses packet contents; tcpdump is run with an argument array, never a shell.
package evidence
