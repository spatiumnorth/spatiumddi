### Fixed

- **A slot upgrade that was killed is no longer reported as a timeout** (#6072). Fleet now says the apply was killed, after how long and by which signal; "timed out" is kept for an apply that reached its time limit.
