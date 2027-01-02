### Fixed

- The Dynamic Updates dialog now shows what each Windows DNS server's zone really has, and saving it no longer sets the zone to "None" unless you untick the box, which says what that does. API and Copilot callers ask for it with `windows_updates: "refuse_all"` ([#7389](https://github.com/spatiumnorth/spatiumddi/issues/7389)).
