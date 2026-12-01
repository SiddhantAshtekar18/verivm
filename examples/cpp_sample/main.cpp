#include <iostream>
#include <numeric>
#include <string>
#include <vector>

int main(int argc, char* argv[]) {
    const std::string mode = argc > 1 ? argv[1] : "pass";
    if (mode == "sum") {
        std::vector<int> nums{1, 2, 3, 4, 5};
        const int s = std::accumulate(nums.begin(), nums.end(), 0);
        if (s != 15) {
            std::cerr << "expected 15, got " << s << "\n";
            return 1;
        }
        std::cout << "sum=" << s << "\n";
        return 0;
    }
    std::cout << "cpp20 ok\n";
    return 0;
}
