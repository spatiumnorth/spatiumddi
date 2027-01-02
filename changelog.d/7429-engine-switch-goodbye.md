### Fixed

- A second machine under the server's name is not let in while the appliance's own DNS agent runs, also during a Fleet DNS engine switch. A save that returns to the previous engine before the new one is up gives the server row that engine back, with its settings, also when it clears the DNS group (#7454). The agents now log the whole refusal message (#7429).
