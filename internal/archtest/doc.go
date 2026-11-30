// Package archtest enforces Specter's network fence at the source level, as a
// second line of defence behind the forbidigo lint rule: only internal/scope
// may open network connections, only internal/stand may run processes, and
// no third-party networking code may be imported.
package archtest
