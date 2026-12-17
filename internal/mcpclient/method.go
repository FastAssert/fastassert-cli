package mcpclient

// method is a JSON-RPC request this client may send. The type is unexported and the only values
// are the six below, so no caller can name tools/call, resources/read or prompts/get: the client
// lists a server's surface and must never run its code (SECURITY.md, list-only client).
// A test scans the package source to keep it that way.
type method struct{ name string }

var (
	methodDiscover      = method{"server/discover"}
	methodInitialize    = method{"initialize"}
	methodToolsList     = method{"tools/list"}
	methodPromptsList   = method{"prompts/list"}
	methodResourcesList = method{"resources/list"}
	methodTemplatesList = method{"resources/templates/list"}
)

// notificationInitialized completes the 2025-11-25 handshake; it is a notification, not a method.
const notificationInitialized = "notifications/initialized"
