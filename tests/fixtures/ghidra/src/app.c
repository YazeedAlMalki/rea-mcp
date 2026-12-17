__declspec(dllimport) int core_add(int a, int b);
__declspec(dllimport) int net_send(int bytes);
__declspec(dllimport) int ui_draw(int width);

int main(int argc, char **argv) {
    (void)argv;
    return core_add(argc, 1) + net_send(argc) + ui_draw(argc);
}
