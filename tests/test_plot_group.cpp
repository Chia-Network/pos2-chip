#include "common/Utils.hpp"
#include "pos/ProofParams.hpp"
#include "pos/ProofValidator.hpp"
#include "plot/PlotFile.hpp"
#include "plot/Plotter.hpp"
#include "prove/Prover.hpp"
#include "solve/Solver.hpp"
#include "pos/sha/sha256.hpp"
#include "test_util.h"

#include <filesystem>
#include <set>

TEST_SUITE_BEGIN("plot-group");

TEST_CASE("plot-parameter-strength-limit")
{
    CHECK_NOTHROW(PlotGroupParams(PlotGroupId {}, 18, 15, 0));
    CHECK_NOTHROW(PlotProofParams::create_raw(PlotId {}, 18, 15));
    CHECK_THROWS_AS(PlotGroupParams(PlotGroupId {}, 18, 16, 0), std::invalid_argument);
    CHECK_THROWS_AS(PlotProofParams::create_raw(PlotId {}, 18, 16), std::invalid_argument);
    CHECK_NOTHROW(PlotGroupParams(PlotGroupId {}, 20, 17, 0));
}

TEST_CASE("plot-group-full")
{
    constexpr const char* CHALLENGE_HEX = "3e91b7d4c82a506f14fd63a9b075ec219a46d8f3527b1c0ee6a934850dcf7200";
    constexpr const char* PLOT_GROUP_ID_HEX = "c6b84729c23dc6d60c92f22c17083f47845c1179227c5509f07a5d2804a7b835";
    constexpr int k = 18;
    constexpr int strength = 2;

    PlotGroupId plot_group_id(PLOT_GROUP_ID_HEX);

    PlotGroupParams group_params(plot_group_id, k, strength, 0);
    PlotProofParams params = group_params.get_plot_params_for_index(0);
    Plotter plotter(params);
    PlotData plot = plotter.run();

    // Create a plot and serialize it as a plot group
    std::filesystem::create_directories(".test_plots");
    std::string file_name = (std::string(".test_plots/test-plot-") + "k") +
                             std::to_string(k) + "_" + PLOT_GROUP_ID_HEX +
                             ".test_plot.bin";

    PlotGroupFile::writeData(
        file_name, plot, group_params, PlotGroupFile::PROOFS_PER_CHUNK_BITS, {});

    GroupProver prover(file_name);

    std::array<uint8_t, 32> challenge = Utils::hexToBytes(CHALLENGE_HEX);
    std::vector<PlotQualityChains> quality_chains;
    bool found_quality = false;

    for (uint16_t challenge_index = 0; challenge_index < 256; challenge_index++) {
        challenge.back() = uint8_t(challenge_index);
        quality_chains = prover.prove(challenge);

        for (auto const& pqc : quality_chains) {
            if (!pqc.quality_chains.empty()) {
                found_quality = true;
                break;
            }
        }

        if (found_quality) {
            break;
        }
    }

    ENSURE(found_quality);

    for (auto& pqc : quality_chains) {
        ProofValidator proof_validator(group_params, 0);

        for (auto& qc: pqc.quality_chains) {
            std::vector<uint32_t> x_bits_list;
            ProofFragmentCodec fragment_codec(params);

            for (auto const& fragment: qc.chain_links) {
                std::array<uint32_t, 4> x_bits = fragment_codec.get_x_bits_from_proof_fragment(fragment);

                for (auto const& x_bit: x_bits) {
                    x_bits_list.push_back(x_bit);
                }
            }

            Solver solver(params);
            auto proofs = solver.solve(Solver::XBitsList(x_bits_list));

            ENSURE(!proofs.empty());

            for (auto const& proof: proofs) {
                std::optional<QualityChainLinks> validated_chain
                    = proof_validator.validate_full_proof(proof, challenge);

                ENSURE(validated_chain.has_value());
            }
        }
    }
}

TEST_CASE("test_no_duplicate_qualities_for_known_challenge")
{
    uint8_t k = 18;
    uint8_t strength = 2;
    uint16_t index = 0;
    uint8_t meta_group = 0;
    PlotGroupId plot_group_id("1212121212121212121212121212121212121212121212121212121212121212");
    std::array<uint8_t, 112> memo = {};

    std::filesystem::create_directories(".test_plots");
    std::string plot_path = ".test_plots/pos2_dup_qualities_k18.gplot";

    if (!std::filesystem::exists(plot_path)) {
        PlotGroupParams group_params(plot_group_id, k, strength, meta_group);
        PlotProofParams params = group_params.get_plot_params_for_index(index);

        Plotter plotter(params);
        PlotData plot = plotter.run();

        PlotGroupFile::writeData(
            plot_path, plot, group_params, PlotGroupFile::PROOFS_PER_CHUNK_BITS, memo
        );
    }

    GroupProver prover(plot_path);

    auto const& info = prover.getPlotGroup().getInfo();
    ENSURE(info.k == k);
    ENSURE(info.strength == strength);

    // Deterministic challenge that currently yields duplicate quality chains.
    // Without fragment deduplication, this challenge returns seven chains instead of five.
    constexpr int32_t CHALLENGE_IDX = 7206;

    std::array<uint8_t, 32> challenge = {};
    *reinterpret_cast<int32_t*>(&challenge) = CHALLENGE_IDX;

    auto qualities = prover.prove(challenge);

    ENSURE(!qualities.empty());

    std::set<QualityChainLinks> uniq;

    for (auto& q : qualities) {
        for (auto qc : q.quality_chains) {
            ENSURE(uniq.insert(qc.chain_links).second);
        }
    }
}

TEST_CASE("plot-group-ans-size-bounds")
{
    // Check that the plot group reader rejects truncated or overflowing LEB128 sizes,
    // invalid ANS blob lengths, and non-ANS data too short to contain a delta.
    std::filesystem::create_directories(".test_plots");
    std::string const path = ".test_plots/test-ans-size-bounds.gplot";
    Guard cleanup([&] {
        std::error_code error;
        std::filesystem::remove(path, error);
    });

    auto check_size = [&](std::span<uint8_t const> bytes, char const* expected_error, uint8_t k = 18) {
        size_t const chunk_count = PlotGroupFile::getChunkCountForK(k);
        std::vector<uint64_t> sizes(chunk_count, 1);
        sizes[0] = bytes.size();
        BitWriter index;
        gsz_encode(sizes, 1, index);

        PlotGroupFile::Header header {};
        header.magic = PlotGroupFile::MAGIC;
        header.version = PlotGroupFile::FORMAT_VERSION;
        header.k = k;
        header.strength = 2;
        header.group_size = 1;
        header.chunk_index_offset = sizeof(header) + bytes.size() + chunk_count - 1;

        {
            std::ofstream out(path, std::ios::binary);
            out.exceptions(std::ios::badbit | std::ios::failbit);
            out.write(reinterpret_cast<char const*>(&header), sizeof(header));
            out.write(reinterpret_cast<char const*>(bytes.data()), bytes.size());
            std::vector<uint8_t> remaining_chunks(chunk_count - 1, 0);
            out.write(reinterpret_cast<char const*>(remaining_chunks.data()), remaining_chunks.size());
            auto const index_bytes = index.asBytes();
            out.write(reinterpret_cast<char const*>(index_bytes.data()), index_bytes.size());
        }

        auto plot = PlotGroupFile::open(path);
        std::vector<std::vector<ProofFragment>> fragments(1);
        CHECK_THROWS_WITH_AS(plot.readChunk(0, fragments), expected_error, std::runtime_error);
    };

    for (size_t length = 1; length < 10; ++length) {
        CAPTURE(length);
        std::vector<uint8_t> bytes(length, 0x80);
        check_size(bytes, "Truncated ANS blob size");
    }

    std::array<uint8_t, 10> bytes;
    bytes.fill(0xff);
    for (unsigned last = 0; last <= 255; ++last) {
        CAPTURE(last);
        bytes.back() = static_cast<uint8_t>(last);
        // Valid sizes reach the blob length check because the chunk has no payload.
        check_size(bytes, last <= 1 ? "Invalid ANS blob size" : "ANS blob size exceeds 64 bits");
    }

    // A terminator after the tenth byte must not make an oversized encoding valid.
    std::array<uint8_t, 11> overlong;
    overlong.fill(0x80);
    overlong.back() = 0;
    check_size(overlong, "ANS blob size exceeds 64 bits");

    // The ANS blob must be nonempty and leave room for the non-ANS data.
    for (uint8_t const ans_size : std::array<uint8_t, 3>{0, 2, 3}) {
        CAPTURE(ans_size);
        std::array<uint8_t, 3> const invalid_size = {ans_size, 1, 0};
        check_size(invalid_size, "Invalid ANS blob size");
    }

    // One byte cannot hold a delta at k18. At k24, even two bytes are insufficient.
    for (uint8_t const k : std::array<uint8_t, 2>{18, 24}) {
        CAPTURE(k);
        for (size_t non_ans_size = 1; non_ans_size * 8 < size_t(k - 7); ++non_ans_size) {
            CAPTURE(non_ans_size);
            std::vector<uint8_t> chunk(2 + non_ans_size, 0);
            chunk[0] = 1;
            // This ANS end marker lets FSE reach the write that previously crashed.
            chunk[1] = 1;
            check_size(chunk, "Non-ANS data is too short to contain a delta", k);
        }
    }
}

TEST_CASE("plot-group-dense-chunk")
{
    /// Regression test for the updated upper-bound capacity estimation for chunk deltas.
    std::filesystem::create_directories(".test_plots");
    std::string const path = ".test_plots/test-dense-chunk.gplot";
    Guard cleanup([&] {
        std::error_code error;
        std::filesystem::remove(path, error);
    });

    for (uint8_t const k : std::array<uint8_t, 2>{18, 20}) {
        CAPTURE(k);

        PlotGroupParams params(PlotGroupId {}, k, 2, 0);

        ChunkedProofFragments data;
        data.proof_fragments_chunks.resize(PlotGroupFile::getChunkCountForK(k));

        uint64_t const range_per_chunk = 1ull << (k + PlotGroupFile::PROOFS_PER_CHUNK_BITS);

        for (size_t chunk = 0; chunk < data.proof_fragments_chunks.size(); ++chunk) {
            size_t count = 64;

            if (chunk == 0) {
                // The previous method calculated a capacity of 106 deltas for a chunk in a single-plot group.
                count = 108;
            }
            for (size_t entry = 0; entry < count; ++entry) {
                // Unit deltas have zero quotients and use exactly k-7 non-ANS bits.
                // This will excercise the minimum bits per delta.
                data.proof_fragments_chunks[chunk].push_back(chunk * range_per_chunk + entry + 1);
            }
        }

        PlotGroupFile::writeData(path, data, params, PlotGroupFile::PROOFS_PER_CHUNK_BITS, {});
        auto plot = PlotGroupFile::open(path);
        std::vector<std::vector<ProofFragment>> fragments(1);
        plot.readChunk(0, fragments);
        CHECK(fragments[0] == data.proof_fragments_chunks[0]);
    }
}

namespace {
struct SparseIndexFixture {
    static constexpr size_t stride = PlotGroupFile::CHUNKS_PER_CHECKPOINT;
    std::string path;
    PlotGroupFile::Header header {};
    BitWriter encoded;
    std::vector<PlotGroupFile::Checkpoint> checkpoints;
    uint64_t count;
    uint64_t base_size;
    uint64_t extra;

    SparseIndexFixture(uint8_t k, std::string const& name)
        : path(".test_plots/" + name + ".gplot")
        , count(PlotGroupFile::getChunkCountForK(k))
    {
        header.magic = PlotGroupFile::MAGIC;
        header.version = PlotGroupFile::FORMAT_VERSION;
        header.k = k;
        header.strength = 2;
        header.group_size = k == 20 ? 3 : 1;
        header.memo_length = 7;
        base_size = k == 20 ? gsz_expected_for_g(3) : 5;
        extra = uint64_t(1) << gsz_rice_k_for_g(header.group_size);

        // A larger first chunk makes successive blocks start at different bits within a byte.
        std::array<uint64_t, stride> sizes;
        sizes.fill(base_size);
        sizes.front() += extra;
        for (size_t first = 0; first < count; first += stride) {
            checkpoints.push_back({ encoded.bitCount(), offset(first) });
            gsz_encode(sizes, header.group_size, encoded);
        }
        header.chunk_index_offset = offset(count);
        checkpoints.push_back({ encoded.bitCount(), header.chunk_index_offset });
        std::filesystem::create_directories(".test_plots");
        write(encoded.asBytes());
    }

    ~SparseIndexFixture()
    {
        std::error_code error;
        std::filesystem::remove(path, error);
    }

    uint64_t offset(uint64_t chunk) const
    {
        return sizeof(header) + header.memo_length + base_size * chunk
            + cdiv(chunk, stride) * extra;
    }

    void write(std::span<uint8_t const> bytes) const
    {
        std::ofstream out(path, std::ios::binary);
        out.exceptions(std::ios::badbit | std::ios::failbit);
        out.write(reinterpret_cast<char const*>(&header), sizeof(header));
        out.seekp(header.chunk_index_offset);
        out.write(reinterpret_cast<char const*>(bytes.data()), bytes.size());
    }
};
}

TEST_CASE("buildSparseIndex records the writer's bit and file offsets")
{
    for (uint8_t k: std::array<uint8_t, 3> { 18, 20, 28 }) {
        CAPTURE(k);
        SparseIndexFixture fixture(k, "build-sparse-index");
        auto plot = PlotGroupFile::open(fixture.path);
        std::vector<PlotGroupFile::Checkpoint> storage(PlotGroupFile::getCheckpointCountForK(k));
        auto index = plot.buildSparseIndex(storage);
        CHECK(index.checkpoints.data() == storage.data());
        CHECK(index.info == plot.getInfo());
        REQUIRE(index.checkpoints.size() == fixture.checkpoints.size());
        for (size_t i = 0; i < index.checkpoints.size(); ++i) {
            CAPTURE(i);
            CHECK(index.checkpoints[i].bit_position == fixture.checkpoints[i].bit_position);
            CHECK(index.checkpoints[i].chunk_offset == fixture.checkpoints[i].chunk_offset);
        }
        if (k == 28) {
            CHECK(index.checkpoints.size() == 1025);
            CHECK(sizeof(index.checkpoints.front()) == 16);
        }
    }
}

TEST_CASE("buildSparseIndex rejects incorrectly sized checkpoint buffers before writing")
{
    SparseIndexFixture fixture(18, "sparse-index-capacity");
    auto plot = PlotGroupFile::open(fixture.path);
    REQUIRE(PlotGroupFile::getCheckpointCountForK(18) == 2);
    std::array<PlotGroupFile::Checkpoint, 3> storage {};
    for (size_t count: { 0u, 1u, 3u }) {
        CAPTURE(count);
        auto checkpoints = std::span(storage).first(count);
        CHECK_THROWS_AS(plot.buildSparseIndex(checkpoints), std::invalid_argument);
        PlotGroupFile::SparseIndex index { plot.getInfo(), checkpoints };
        CHECK_THROWS_AS(
            plot.locateChunks(index, std::array { Range { 0, 0 } }), std::invalid_argument);
        for (auto const& checkpoint: storage) {
            CHECK(checkpoint.bit_position == 0);
            CHECK(checkpoint.chunk_offset == 0);
        }
    }
}

TEST_CASE("locateChunks resolves only the requested chunks from writer checkpoints")
{
    for (uint8_t k: std::array<uint8_t, 3> { 18, 20, 28 }) {
        CAPTURE(k);
        SparseIndexFixture fixture(k, "locate-chunks");
        auto plot = PlotGroupFile::open(fixture.path);
        PlotGroupFile::SparseIndex index { plot.getInfo(), fixture.checkpoints };
        uint64_t const boundary = std::min<uint64_t>(fixture.stride, fixture.count / 2);
        uint64_t const span = uint64_t(1)
            << (fixture.header.k + PlotGroupFile::PROOFS_PER_CHUNK_BITS);
        uint64_t const last = fixture.count - 1;
        auto range
            = [&](uint64_t first, uint64_t end) { return Range { first * span, end * span - 1 }; };

        CHECK(plot.locateChunks(index, {}).empty());
        if (fixture.count > fixture.stride) {
            REQUIRE(index.checkpoints[1].bit_position % 8 != 0);
        }
        // The range includes the first fragment on the boundary. The next request repeats it.
        std::array ranges { range(last - 1, last + 1),
            Range { boundary * span - 1, boundary * span },
            Range { boundary * span, boundary * span },
            range(0, 2),
            range(boundary + 3, boundary + 4) };
        auto locations = plot.locateChunks(index, ranges);
        std::array<uint64_t, 7> chunks {
            0, 1, boundary - 1, boundary, boundary + 3, last - 1, last
        };
        REQUIRE(locations.size() == chunks.size());
        for (auto chunk: chunks) {
            CAPTURE(chunk);
            auto const& location = locations.at(chunk);
            CHECK(location.offset == fixture.offset(chunk));
            CHECK(location.size == fixture.offset(chunk + 1) - fixture.offset(chunk));
        }

        for (Range bad: { Range { 2, 1 }, range(fixture.count, fixture.count + 1) }) {
            CHECK_THROWS_AS(plot.locateChunks(index, std::array { bad }), std::out_of_range);
        }
        ++index.info.meta_group;
        CHECK_THROWS_AS(plot.locateChunks(index, ranges), std::runtime_error);
    }
}

TEST_CASE("plot-group-sparse-index rejects damaged blocks")
{
    SparseIndexFixture fixture(20, "damaged-sparse-index");
    std::vector<PlotGroupFile::Checkpoint> storage(fixture.checkpoints.size());
    auto index = PlotGroupFile::open(fixture.path).buildSparseIndex(storage);
    auto bytes = fixture.encoded.asBytes();
    uint64_t const last = (uint64_t(1) << (2 * fixture.header.k)) - 1;
    std::array first_chunk { Range { 0, 0 } };
    std::array last_chunk { Range { last, last } };

    SUBCASE("a lookup confined to the last block skips the damaged first block")
    {
        std::vector<uint8_t> damaged(bytes.begin(), bytes.end());
        std::fill_n(damaged.begin(), 32, uint8_t{0xff});
        fixture.write(damaged);
        auto plot = PlotGroupFile::open(fixture.path);
        auto locations = plot.locateChunks(index, last_chunk);
        CHECK(locations.at(fixture.count - 1).offset == fixture.offset(fixture.count - 1));
        CHECK_THROWS(plot.locateChunks(index, first_chunk));
        CHECK_THROWS(plot.buildSparseIndex(storage));
    }
    SUBCASE("truncating the index invalidates both cached and fresh lookups")
    {
        fixture.write(bytes.first(bytes.size() - 3));
        auto plot = PlotGroupFile::open(fixture.path);
        CHECK_THROWS(plot.locateChunks(index, first_chunk));
        CHECK_THROWS(plot.buildSparseIndex(storage));
    }
    SUBCASE("the index cannot overlap the memo")
    {
        fixture.header.chunk_index_offset = sizeof(fixture.header);
        fixture.write(bytes);
        CHECK_THROWS_AS(PlotGroupFile::open(fixture.path), std::runtime_error);
    }
    SUBCASE("a complete extra byte is invalid even when it is zero")
    {
        std::vector<uint8_t> extended(bytes.begin(), bytes.end());
        extended.push_back(0);
        fixture.write(extended);
        CHECK_THROWS_AS(
            PlotGroupFile::open(fixture.path).buildSparseIndex(storage), std::runtime_error);
    }
    SUBCASE("unused bits in the last byte must be zero")
    {
        auto const bit_count = fixture.encoded.bitCount();
        REQUIRE(bit_count % 8 != 0);
        std::vector<uint8_t> damaged(bytes.begin(), bytes.end());
        damaged.at(bit_count / 8) |= 0x80;
        fixture.write(damaged);
        CHECK_THROWS_AS(
            PlotGroupFile::open(fixture.path).buildSparseIndex(storage), std::runtime_error);
    }
    SUBCASE("a chunk can be too short even when the sizes sum to the data length")
    {
        std::vector<uint64_t> sizes(fixture.count, fixture.base_size);
        sizes.back() = 3;
        fixture.header.chunk_index_offset = sizeof(fixture.header) + fixture.header.memo_length
            + (fixture.count - 1) * fixture.base_size + sizes.back();
        BitWriter encoded;
        gsz_encode(sizes, fixture.header.group_size, encoded);
        fixture.write(encoded.asBytes());
        CHECK_THROWS_AS(
            PlotGroupFile::open(fixture.path).buildSparseIndex(storage), std::runtime_error);
    }
    SUBCASE("chunk sizes must cover exactly the data before the index")
    {
        uint64_t const end = fixture.header.chunk_index_offset;
        std::vector<std::vector<ProofFragment>> out(fixture.header.group_size);
        for (auto index_offset: { end - 1, end + 1 }) {
            fixture.header.chunk_index_offset = index_offset;
            fixture.write(bytes);
            auto plot = PlotGroupFile::open(fixture.path);
            CHECK_THROWS(plot.buildSparseIndex(storage));
            CHECK_THROWS_WITH_AS(plot.readChunk(fixture.count - 1, out),
                "Chunk sizes do not cover the plot group", std::runtime_error);
        }
    }
}

TEST_CASE("readChunk appends the requested fragments and includes both range endpoints")
{
    constexpr uint8_t k = 18;
    constexpr uint64_t span = uint64_t(1) << (k + PlotGroupFile::PROOFS_PER_CHUNK_BITS);
    ChunkedProofFragments data;
    auto& chunks = data.proof_fragments_chunks;
    chunks.resize(PlotGroupFile::getChunkCountForK(k));
    for (size_t i = 0; i < chunks.size(); ++i) {
        for (size_t j = 0; j < 50 + i % 16; ++j) {
            chunks[i].push_back(i * span + 3 * j + 1);
        }
    }
    std::filesystem::create_directories(".test_plots");
    std::string const path = ".test_plots/read-chunk.gplot";
    Guard cleanup([&] {
        std::error_code error;
        std::filesystem::remove(path, error);
    });
    PlotGroupParams params(PlotGroupId {}, k, 2, 0);
    PlotGroupFile::writeData(path, data, params, PlotGroupFile::PROOFS_PER_CHUNK_BITS, {});
    auto plot = PlotGroupFile::open(path);
    for (size_t i: { chunks.size() - 1, size_t(0), chunks.size() / 2 }) {
        CAPTURE(i);
        std::array<std::vector<ProofFragment>, 2> out;
        out[1] = { 17 };
        plot.readChunk(i, out);
        CHECK(out[0] == chunks[i]);
        CHECK(out[1] == std::vector<ProofFragment> { 17 });

        out[0] = { 42 };
        plot.readChunk(i, out, Range { chunks[i][1], chunks[i][3] });
        std::vector<ProofFragment> expected { 42, chunks[i][1], chunks[i][2], chunks[i][3] };
        CHECK(out[0] == expected);
        plot.readChunk(i, out, Range { chunks[i][0] + 1, chunks[i][1] - 1 });
        CHECK(out[0] == expected);
    }
    std::array<std::vector<ProofFragment>, 1> out;
    CHECK_THROWS_AS(plot.readChunk(chunks.size(), out), std::runtime_error);
    CHECK_THROWS_AS(plot.readChunk(0, {}), std::runtime_error);

    uint64_t const too_large = uint64_t(std::vector<uint8_t>{}.max_size()) + 1;
    PlotGroupFile::ChunkLocations locations { { 0, { plot.getInfo().chunks_pos, too_large } } };
    CHECK_THROWS_WITH_AS(plot.readProofsInRange({ 0, 0 }, locations),
        "Chunk size exceeds the buffer or stream limit", std::runtime_error);
}

TEST_SUITE_END();
