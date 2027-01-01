// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// A restored file whose bytes on the disk are not those that came is refused, and the file it would have replaced stays.
// Writes below the temporary folder; exits with 1 when something is wrong.

#include "../src/file_restore.cpp"

#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>

namespace {

using namespace abr::agent;

int failures = 0;

void expect(bool good, const std::string& what) {
    if (!good) {
        ++failures;
        std::cout << "FAILED: " << what << "\n";
    }
}

struct SpoiledWriter : Writer {
    using Writer::Writer;
    // Changes one byte of the open file, as a failing disk would
    void spoil(std::int64_t at) {
        LARGE_INTEGER place;
        place.QuadPart = at;
        DWORD written = 0;
        expect(SetFilePointerEx(handle_, place, nullptr, FILE_BEGIN) && WriteFile(handle_, "y", 1, &written, nullptr),
              "the byte is changed");
    }
};

std::string contents(const std::filesystem::path& path) {
    std::ifstream file(path, std::ios::binary);
    return {std::istreambuf_iterator<char>(file), {}};
}

} // namespace

int main() {
    const auto folder = std::filesystem::canonical(std::filesystem::temp_directory_path()) / "abr-restore-check";
    std::filesystem::remove_all(folder);
    std::filesystem::create_directories(folder);
    std::ofstream(folder / "spoiled.bin", std::ios::binary) << "old";

    std::string name = folder.generic_string(); // C:/Users/...: C/Users/... in the archive
    name.erase(1, 1);
    const std::string data(3'000'001, 'x'); // more than two reads, and no whole number of sectors
    RestoreOrder order;
    order.overwrite = true;
    RestoreReport report;
    int signs = 0;
    {
        SpoiledWriter writer(order, report, [&] { ++signs; });
        const auto write = [&](const std::string& file, const std::string& bytes, bool spoil) {
            tar::Entry entry;
            entry.name = name + "/" + file;
            entry.size = bytes.size();
            writer.begin(entry);
            if (!bytes.empty()) {
                writer.data(bytes.data(), bytes.size());
            }
            if (spoil) {
                writer.spoil(2'500'000);
            }
            writer.end();
        };
        write("spoiled.bin", data, true);
        write("good.bin", data, false);
        write("empty.bin", "", false);
    }
    expect(report.files == 2 && report.verified == 2, "two files are written and checked");
    expect(report.failedCount == 1 && report.failed.size() == 1 &&
              report.failed[0].message.find("differs from the backup") != std::string::npos,
          "the spoiled file is named");
    expect(signs >= 6, "the check tells that it goes on");
    expect(contents(folder / "spoiled.bin") == "old", "the file that was there stays");
    expect(contents(folder / "good.bin") == data, "the good file is whole");
    expect(std::distance(std::filesystem::directory_iterator(folder), {}) == 3, "no temporary file stays");
    std::filesystem::remove_all(folder);
    std::cout << (failures == 0 ? "The check of restored files works.\n" : "") << std::flush;
    return failures == 0 ? 0 : 1;
}
