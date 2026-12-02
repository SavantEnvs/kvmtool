/* Leaks are not the bug class fuzzed here; ASan and UBSan stay fully active. */
int __lsan_is_turned_off(void);
int __lsan_is_turned_off(void) { return 1; }
