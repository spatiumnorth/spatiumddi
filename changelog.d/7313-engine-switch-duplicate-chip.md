### Fixed

- **Switching an appliance's DNS engine no longer leaves it without DNS for about a minute** (#7313). The new engine registers at once again. The "Duplicate agent" chip and its alert also clear as soon as a waiting replacement is let in, so two engine switches in a row no longer raise them for one agent, and their text and the refusal now cover a second machine under a name already in use, including that renaming it also needs its agent state directory cleared.
