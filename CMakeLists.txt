
cmake_minimum_required(VERSION 3.20)
project(Hogsmeade)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

include(FetchContent)

FetchContent_Declare(
        httplib
        GIT_REPOSITORY https://github.com/yhirose/cpp-httplib.git
        GIT_TAG v0.18.3
)

FetchContent_Declare(
        json
        GIT_REPOSITORY https://github.com/nlohmann/json.git
        GIT_TAG v3.12.0
)

FetchContent_MakeAvailable(httplib json)

# Подключение PostgreSQL
list(PREPEND CMAKE_PREFIX_PATH "/opt/homebrew/opt/libpq" "/opt/homebrew/opt/openssl@3")
find_package(PostgreSQL REQUIRED)
find_package(OpenSSL REQUIRED)

add_executable(Hogsmeade main.cpp)

target_link_libraries(Hogsmeade PRIVATE
        httplib::httplib
        nlohmann_json::nlohmann_json
        PostgreSQL::PostgreSQL
        OpenSSL::Crypto
)

# Автоматизированный интеграционный smoke-тест (сервер должен быть запущен отдельно)
enable_testing()
add_test(NAME HogsmeadeSmoke COMMAND bash tests/smoke.sh)
