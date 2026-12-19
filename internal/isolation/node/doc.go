// Package node is the isolation node of remote browser isolation (ADR-0057 option A,
// ADR-0059): it runs one disposable Chromium per session and streams it to the user's browser
// as JPEG frames over a WebSocket, sending mouse and keyboard input back. Page code never runs
// on the user's device. Sessions start from tickets (package isolation).
package node
