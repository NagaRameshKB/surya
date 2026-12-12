// Package a2agw is the A2A v1.0 gateway: a JWS-over-JCS signed Agent Card, verification of
// peer cards against a trust list, and the HTTP+JSON SendMessage / GetTask / CancelTask
// operations. Peer messages are untrusted input to an orchestrator run, and task reads
// return one uniform not-found for "absent" and "not yours". (M3)
package a2agw
