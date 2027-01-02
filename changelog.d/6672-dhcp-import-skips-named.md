### Fixed

- The DHCP import now names, in the preview and the result, each reservation it leaves out because another has the same MAC or IP address, and each client class it leaves out because the server group already has one of that name, saying whether the rule differs. Before, both were dropped without a word after the preview had counted them ([#6672](https://github.com/spatiumnorth/spatiumddi/issues/6672)).
