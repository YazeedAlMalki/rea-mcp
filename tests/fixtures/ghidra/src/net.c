__declspec(dllexport) int net_send(int bytes) { return bytes > 0 ? bytes : -1; }
