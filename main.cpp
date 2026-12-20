
#include "httplib.h"
#include "nlohmann/json.hpp"
#include "libpq-fe.h"

#include <iostream>
#include <string>
#include <unordered_map>
#include <mutex>
#include <chrono>
#include <vector>
#include <regex>
#include <algorithm>
#include <cmath>
#include <initializer_list>
#include <optional>
#include <cctype>
#include <openssl/evp.h>
#include <openssl/rand.h>

using json = nlohmann::json;

// Ограничение количества запросов
struct ClientLimit {
    int requests = 0;
    std::chrono::steady_clock::time_point window_start =
        std::chrono::steady_clock::now();
};

// Подключение к PostgreSQL
PGconn* connectDatabase() {
    PGconn* conn = PQconnectdb(
        "host=localhost port=5432 dbname=hogsmeade client_encoding=UTF8"
    );

    if (PQstatus(conn) != CONNECTION_OK) {
        std::cerr << "Database connection error: "
                  << PQerrorMessage(conn) << std::endl;
        PQfinish(conn);
        return nullptr;
    }

    return conn;
}

// Отправка JSON-ошибки
void sendError(httplib::Response& res,
               int status,
               const std::string& code,
               const std::string& message) {
    res.status = status;
    res.set_content(
        json{
            {"error", {
                {"code", code},
                {"message", message}
            }}
        }.dump(4),
        "application/json; charset=utf-8"
    );
}

// Проверка UUID
bool isValidUUID(const std::string& value) {
    static const std::regex pattern(
        "^[0-9a-fA-F]{8}-"
        "[0-9a-fA-F]{4}-"
        "[0-9a-fA-F]{4}-"
        "[0-9a-fA-F]{4}-"
        "[0-9a-fA-F]{12}$"
    );

    return std::regex_match(value, pattern);
}

// Проверка имени раздела
bool validName(const std::string& name) {
    if (name.empty() || name.size() > 100) {
        return false;
    }

    return name.find_first_not_of(" \t\n\r") != std::string::npos;
}

// Формирование JSON раздела из строки PostgreSQL
json sectionFromRow(PGresult* result, int row = 0) {
    json section;

    section["id"] = PQgetvalue(result, row, 0);
    section["name"] = PQgetvalue(result, row, 1);

    if (PQgetisnull(result, row, 2)) {
        section["description"] = nullptr;
    } else {
        section["description"] = PQgetvalue(result, row, 2);
    }

    section["isActive"] =
        std::string(PQgetvalue(result, row, 3)) == "t";

    return section;
}

// Проверка авторизации и роли оператора
bool authorizeOperator(const httplib::Request& req,
                       httplib::Response& res,
                       PGconn* conn) {
    if (!req.has_header("X-User-Id")) {
        sendError(res, 401, "UNAUTHORIZED",
                  "X-User-Id header is required");
        return false;
    }

    std::string userId = req.get_header_value("X-User-Id");

    if (!isValidUUID(userId)) {
        sendError(res, 401, "UNAUTHORIZED",
                  "Invalid user ID");
        return false;
    }

    const char* values[] = {userId.c_str()};

    PGresult* result = PQexecParams(
        conn,
        "SELECT role, is_logged_in, is_blocked "
        "FROM hogsmeade.accounts WHERE id = $1::uuid",
        1,
        nullptr,
        values,
        nullptr,
        nullptr,
        0
    );

    if (PQresultStatus(result) != PGRES_TUPLES_OK ||
        PQntuples(result) == 0) {
        PQclear(result);
        sendError(res, 401, "UNAUTHORIZED",
                  "Account not found");
        return false;
    }

    std::string role = PQgetvalue(result, 0, 0);
    bool loggedIn = std::string(PQgetvalue(result, 0, 1)) == "t";
    bool blocked = std::string(PQgetvalue(result, 0, 2)) == "t";

    PQclear(result);

    if (blocked) {
        sendError(res, 403, "ACCOUNT_BLOCKED", "Account is blocked");
        return false;
    }
    if (!loggedIn) {
        sendError(res, 401, "UNAUTHORIZED", "User is not logged in");
        return false;
    }

    if (role != "OPERATOR") {
        sendError(res, 403, "FORBIDDEN",
                  "Only operators can manage sections");
        return false;
    }

    return true;
}


// ---------------- Дополнительные общие функции ----------------
struct AuthAccount {
    std::string id;
    std::string email;
    std::string fullName;
    std::string role;
    bool loggedIn = false;
    bool blocked = false;
    bool emailConfirmed = false;
};

std::string lowerString(std::string value) {
    std::transform(value.begin(), value.end(), value.begin(),
        [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return value;
}

bool validEmail(const std::string& email) {
    if (email.empty() || email.size() > 320) return false;
    auto at = email.find('@');
    return at != std::string::npos && at > 0 &&
           email.find('.', at) != std::string::npos &&
           email.find(' ', 0) == std::string::npos;
}

bool validPassword(const std::string& password) {
    if (password.size() < 8 || password.size() > 128) return false;
    bool letter = false, digit = false;
    for (unsigned char c : password) {
        if (std::isalpha(c)) letter = true;
        if (std::isdigit(c)) digit = true;
    }
    return letter && digit;
}

std::string hexEncode(const unsigned char* data, size_t size) {
    static const char* digits = "0123456789abcdef";
    std::string result;
    result.reserve(size * 2);
    for (size_t i = 0; i < size; ++i) {
        result.push_back(digits[data[i] >> 4]);
        result.push_back(digits[data[i] & 15]);
    }
    return result;
}

bool hexDecode(const std::string& value, std::vector<unsigned char>& out) {
    if (value.size() % 2 != 0) return false;
    out.clear();
    for (size_t i = 0; i < value.size(); i += 2) {
        try { out.push_back(static_cast<unsigned char>(std::stoul(value.substr(i, 2), nullptr, 16))); }
        catch (...) { return false; }
    }
    return true;
}

// Хэш пароля: PBKDF2-HMAC-SHA256, отдельная случайная соль для каждого аккаунта.
std::string hashPassword(const std::string& password) {
    unsigned char salt[16];
    unsigned char hash[32];
    if (RAND_bytes(salt, sizeof(salt)) != 1) return "";
    if (PKCS5_PBKDF2_HMAC(password.c_str(), static_cast<int>(password.size()),
                          salt, sizeof(salt), 120000, EVP_sha256(),
                          sizeof(hash), hash) != 1) return "";
    return "pbkdf2$120000$" + hexEncode(salt, sizeof(salt)) + "$" +
           hexEncode(hash, sizeof(hash));
}

bool verifyPassword(const std::string& password, const std::string& stored) {
    // Старые учебные seed-записи могут содержать bcrypt-хэш. Для них
    // пароль не сравнивается с несовместимым форматом; используйте регистрацию
    // нового пользователя либо обновлённый seed.sql с тестовым паролем.
    if (stored.rfind("pbkdf2$", 0) != 0) return false;
    auto p1 = stored.find('$', 7);
    if (p1 == std::string::npos) return false;
    auto p2 = stored.find('$', p1 + 1);
    if (p2 == std::string::npos) return false;
    int iterations = 0;
    try { iterations = std::stoi(stored.substr(7, p1 - 7)); }
    catch (...) { return false; }
    if (iterations < 10000 || iterations > 1000000) return false;
    std::vector<unsigned char> salt, expected;
    if (!hexDecode(stored.substr(p1 + 1, p2 - p1 - 1), salt) ||
        !hexDecode(stored.substr(p2 + 1), expected) || expected.size() != 32) return false;
    unsigned char actual[32];
    if (PKCS5_PBKDF2_HMAC(password.c_str(), static_cast<int>(password.size()),
                          salt.data(), static_cast<int>(salt.size()), iterations,
                          EVP_sha256(), sizeof(actual), actual) != 1) return false;
    unsigned char diff = 0;
    for (size_t i = 0; i < sizeof(actual); ++i) diff |= actual[i] ^ expected[i];
    return diff == 0;
}

bool loadAuthenticatedAccount(const httplib::Request& req,
                              httplib::Response& res,
                              PGconn* conn,
                              AuthAccount& account) {
    if (!req.has_header("X-User-Id")) {
        sendError(res, 401, "UNAUTHORIZED", "X-User-Id header is required");
        return false;
    }
    account.id = req.get_header_value("X-User-Id");
    if (!isValidUUID(account.id)) {
        sendError(res, 400, "VALIDATION_ERROR", "Invalid user ID");
        return false;
    }
    const char* values[] = {account.id.c_str()};
    PGresult* r = PQexecParams(conn,
        "SELECT email, full_name, role, is_logged_in, is_blocked, email_confirmed "
        "FROM hogsmeade.accounts WHERE id=$1::uuid", 1, nullptr, values, nullptr, nullptr, 0);
    if (PQresultStatus(r) != PGRES_TUPLES_OK || PQntuples(r) == 0) {
        PQclear(r); sendError(res, 401, "UNAUTHORIZED", "Account not found"); return false;
    }
    account.email = PQgetvalue(r,0,0);
    account.fullName = PQgetvalue(r,0,1);
    account.role = PQgetvalue(r,0,2);
    account.loggedIn = std::string(PQgetvalue(r,0,3)) == "t";
    account.blocked = std::string(PQgetvalue(r,0,4)) == "t";
    account.emailConfirmed = std::string(PQgetvalue(r,0,5)) == "t";
    PQclear(r);
    if (account.blocked) { sendError(res, 403, "ACCOUNT_BLOCKED", "Account is blocked"); return false; }
    if (!account.loggedIn) { sendError(res, 401, "UNAUTHORIZED", "User is not logged in"); return false; }
    return true;
}

bool requireRole(const AuthAccount& account, httplib::Response& res,
                 std::initializer_list<const char*> roles) {
    for (const char* role : roles) if (account.role == role) return true;
    sendError(res, 403, "FORBIDDEN", "Insufficient permissions");
    return false;
}

json orderFromRow(PGresult* r, int i, bool includeAccount) {
    json o = {
        {"id", PQgetvalue(r,i,0)},
        {"itemId", PQgetvalue(r,i,1)},
        {"itemTitle", PQgetvalue(r,i,2)},
        {"quantity", std::stoi(PQgetvalue(r,i,3))},
        {"discountPercent", std::stoi(PQgetvalue(r,i,4))},
        {"totalPrice", std::stod(PQgetvalue(r,i,5))},
        {"status", PQgetvalue(r,i,6)},
        {"createdAt", PQgetvalue(r,i,7)}
    };
    if (includeAccount) o["accountId"] = PQgetvalue(r,i,8);
    return o;
}


int main() {
    httplib::Server server;

    // Middleware: проверка API-ключа и ограничение запросов
    std::unordered_map<std::string, ClientLimit> clients;
    std::mutex clients_mutex;

    server.set_pre_routing_handler(
        [&](const httplib::Request& req, httplib::Response& res) {

            // Административные маршруты требуют API-ключ
            if (req.path.rfind("/api/v1/admin", 0) == 0) {
                if (!req.has_header("X-API-Key") ||
                    req.get_header_value("X-API-Key") !=
                    "hogsmeade-secret") {

                    sendError(res, 403, "FORBIDDEN",
                              "Invalid or missing API key");

                    return httplib::Server::HandlerResponse::Handled;
                }
            }

            // Ограничение: 60 запросов за 60 секунд с одного IP
            {
                std::lock_guard<std::mutex> lock(clients_mutex);

                auto now = std::chrono::steady_clock::now();
                auto& client = clients[req.remote_addr];

                auto elapsed =
                    std::chrono::duration_cast<std::chrono::seconds>(
                        now - client.window_start
                    ).count();

                if (elapsed >= 60) {
                    client.requests = 0;
                    client.window_start = now;
                }

                client.requests++;

                if (client.requests > 60) {
                    sendError(res, 429, "TOO_MANY_REQUESTS",
                              "Request limit exceeded");

                    return httplib::Server::HandlerResponse::Handled;
                }
            }

            return httplib::Server::HandlerResponse::Unhandled;
        }
    );

    // Проверка подключения к базе данных
    PGconn* startupConnection = connectDatabase();

    if (startupConnection == nullptr) {
        std::cerr << "Cannot start server without database"
                  << std::endl;
        return 1;
    }

    PQfinish(startupConnection);

    std::cout << "Database connected successfully" << std::endl;

    // GET /api/v1/health
    server.Get("/api/v1/health",
        [](const httplib::Request&, httplib::Response& res) {

            PGconn* conn = connectDatabase();

            if (!conn) {
                sendError(res, 500, "DATABASE_ERROR",
                          "Database connection failed");
                return;
            }

            PGresult* result = PQexec(
                conn,
                "SELECT COUNT(*) FROM hogsmeade.items"
            );

            if (PQresultStatus(result) != PGRES_TUPLES_OK) {
                PQclear(result);
                PQfinish(conn);

                sendError(res, 500, "DATABASE_ERROR",
                          "Cannot read items count");
                return;
            }

            std::string count = PQgetvalue(result, 0, 0);

            PQclear(result);
            PQfinish(conn);

            res.set_content(
                json{
                    {"data", {
                        {"status", "ok"},
                        {"service", "Hogsmeade"},
                        {"database", "connected"},
                        {"items_count", count}
                    }}
                }.dump(4),
                "application/json; charset=utf-8"
            );
        }
    );

    // GET /api/v1/sections
    server.Get("/api/v1/sections",
        [](const httplib::Request& req, httplib::Response& res) {
            PGconn* conn = connectDatabase();
            if (!conn) { sendError(res,500,"DATABASE_ERROR","Database connection failed"); return; }
            bool privileged=false;
            if(req.has_header("X-User-Id") && isValidUUID(req.get_header_value("X-User-Id"))) {
                std::string uid=req.get_header_value("X-User-Id"); const char* v[]={uid.c_str()};
                PGresult* a=PQexecParams(conn,"SELECT role FROM hogsmeade.accounts WHERE id=$1::uuid AND is_logged_in=TRUE AND is_blocked=FALSE",1,nullptr,v,nullptr,nullptr,0);
                if(PQresultStatus(a)==PGRES_TUPLES_OK && PQntuples(a)>0) { std::string role=PQgetvalue(a,0,0); privileged=(role=="OPERATOR"||role=="ADMIN"); }
                PQclear(a);
            }
            PGresult* result=PQexec(conn,privileged ?
                "SELECT id::text,name,description,is_active FROM hogsmeade.sections ORDER BY name" :
                "SELECT id::text,name,description,is_active FROM hogsmeade.sections WHERE is_active=TRUE ORDER BY name");
            if(PQresultStatus(result)!=PGRES_TUPLES_OK){PQclear(result);PQfinish(conn);sendError(res,500,"DATABASE_ERROR","Cannot get sections");return;}
            json data=json::array();for(int i=0;i<PQntuples(result);++i)data.push_back(sectionFromRow(result,i));
            PQclear(result);PQfinish(conn);res.set_content(json{{"data",data}}.dump(4),"application/json; charset=utf-8");
        }
    );

    // GET /api/v1/items?sectionId={uuid}&search={text}
    server.Get("/api/v1/items",
        [](const httplib::Request& req, httplib::Response& res) {
            PGconn* conn=connectDatabase();if(!conn){sendError(res,500,"DATABASE_ERROR","Database connection failed");return;}
            bool privileged=false;
            if(req.has_header("X-User-Id")&&isValidUUID(req.get_header_value("X-User-Id"))){std::string uid=req.get_header_value("X-User-Id");const char*v[]={uid.c_str()};PGresult*a=PQexecParams(conn,"SELECT role FROM hogsmeade.accounts WHERE id=$1::uuid AND is_logged_in=TRUE AND is_blocked=FALSE",1,nullptr,v,nullptr,nullptr,0);if(PQresultStatus(a)==PGRES_TUPLES_OK&&PQntuples(a)>0){std::string role=PQgetvalue(a,0,0);privileged=(role=="OPERATOR"||role=="ADMIN");}PQclear(a);}
            std::string q="SELECT i.id::text,i.section_id::text,i.title,i.author_or_maker,i.price::text,i.stock_quantity,i.is_active,s.name FROM hogsmeade.items i JOIN hogsmeade.sections s ON i.section_id=s.id WHERE TRUE";
            std::vector<std::string> params; if(!privileged)q+=" AND i.is_active=TRUE AND s.is_active=TRUE";
            if(req.has_param("sectionId")){std::string section=req.get_param_value("sectionId");if(!isValidUUID(section)){PQfinish(conn);sendError(res,400,"VALIDATION_ERROR","Invalid sectionId");return;}params.push_back(section);q+=" AND i.section_id=$"+std::to_string(params.size())+"::uuid";}
            if(req.has_param("search")){std::string search=req.get_param_value("search");params.push_back("%"+search+"%");q+=" AND i.title ILIKE $"+std::to_string(params.size());}
            q+=" ORDER BY i.title";PGresult*r=nullptr;if(params.empty())r=PQexec(conn,q.c_str());else{std::vector<const char*>v;for(auto&x:params)v.push_back(x.c_str());r=PQexecParams(conn,q.c_str(),static_cast<int>(v.size()),nullptr,v.data(),nullptr,nullptr,0);}
            if(PQresultStatus(r)!=PGRES_TUPLES_OK){PQclear(r);PQfinish(conn);sendError(res,500,"DATABASE_ERROR","Cannot get items");return;}
            json data=json::array();for(int i=0;i<PQntuples(r);++i)data.push_back({{"id",PQgetvalue(r,i,0)},{"sectionId",PQgetvalue(r,i,1)},{"title",PQgetvalue(r,i,2)},{"authorOrMaker",PQgetvalue(r,i,3)},{"price",std::stod(PQgetvalue(r,i,4))},{"stockQuantity",std::stoi(PQgetvalue(r,i,5))},{"isActive",std::string(PQgetvalue(r,i,6))=="t"},{"section",PQgetvalue(r,i,7)}});
            PQclear(r);PQfinish(conn);res.set_content(json{{"data",data}}.dump(4),"application/json; charset=utf-8");
        }
    );

    // POST /api/v1/sections
    // Создание нового раздела
    server.Post("/api/v1/sections",
        [](const httplib::Request& req, httplib::Response& res) {

            PGconn* conn = connectDatabase();

            if (!conn) {
                sendError(res, 500, "DATABASE_ERROR",
                          "Database connection failed");
                return;
            }

            if (!authorizeOperator(req, res, conn)) {
                PQfinish(conn);
                return;
            }

            json body;

            try {
                body = json::parse(req.body);
            } catch (...) {
                PQfinish(conn);
                sendError(res, 400, "VALIDATION_ERROR",
                          "Invalid JSON body");
                return;
            }

            if (!body.is_object() ||
                !body.contains("name") ||
                !body["name"].is_string()) {

                PQfinish(conn);
                sendError(res, 400, "VALIDATION_ERROR",
                          "Name is required");
                return;
            }

            std::string name = body["name"].get<std::string>();

            if (!validName(name)) {
                PQfinish(conn);
                sendError(res, 400, "VALIDATION_ERROR",
                          "Name must contain 1-100 characters");
                return;
            }

            std::string description;
            const char* descriptionValue = nullptr;

            if (body.contains("description") &&
                !body["description"].is_null()) {

                if (!body["description"].is_string()) {
                    PQfinish(conn);
                    sendError(res, 400, "VALIDATION_ERROR",
                              "Description must be a string or null");
                    return;
                }

                description =
                    body["description"].get<std::string>();

                if (description.size() > 500) {
                    PQfinish(conn);
                    sendError(res, 400, "VALIDATION_ERROR",
                              "Description cannot exceed 500 characters");
                    return;
                }

                descriptionValue = description.c_str();
            }

            bool isActive = true;

            if (body.contains("isActive")) {
                if (!body["isActive"].is_boolean()) {
                    PQfinish(conn);
                    sendError(res, 400, "VALIDATION_ERROR",
                              "isActive must be boolean");
                    return;
                }

                isActive = body["isActive"].get<bool>();
            }

            std::string activeValue = isActive ? "true" : "false";

            const char* values[] = {
                name.c_str(),
                descriptionValue,
                activeValue.c_str()
            };

            PGresult* result = PQexecParams(
                conn,
                "INSERT INTO hogsmeade.sections "
                "(name, description, is_active) "
                "VALUES ($1, $2, $3::boolean) "
                "RETURNING id::text, name, description, is_active",
                3,
                nullptr,
                values,
                nullptr,
                nullptr,
                0
            );

            if (PQresultStatus(result) != PGRES_TUPLES_OK) {
                std::string sqlState = PQresultErrorField(
                    result, PG_DIAG_SQLSTATE
                ) ? PQresultErrorField(result, PG_DIAG_SQLSTATE) : "";

                PQclear(result);
                PQfinish(conn);

                if (sqlState == "23505") {
                    sendError(res, 409, "SECTION_NAME_ALREADY_EXISTS",
                              "Section with this name already exists");
                } else {
                    sendError(res, 500, "DATABASE_ERROR",
                              "Cannot create section");
                }

                return;
            }

            json section = sectionFromRow(result);

            PQclear(result);
            PQfinish(conn);

            res.status = 201;
            res.set_content(
                json{{"data", section}}.dump(4),
                "application/json; charset=utf-8"
            );
        }
    );

    // PATCH /api/v1/sections/{id}
    // Изменение существующего раздела
    server.Patch(
        R"(/api/v1/sections/([0-9a-fA-F-]{36}))",
        [](const httplib::Request& req, httplib::Response& res) {

            PGconn* conn = connectDatabase();

            if (!conn) {
                sendError(res, 500, "DATABASE_ERROR",
                          "Database connection failed");
                return;
            }

            if (!authorizeOperator(req, res, conn)) {
                PQfinish(conn);
                return;
            }

            std::string id = req.matches[1];

            if (!isValidUUID(id)) {
                PQfinish(conn);
                sendError(res, 400, "VALIDATION_ERROR",
                          "Invalid section ID");
                return;
            }

            json body;

            try {
                body = json::parse(req.body);
            } catch (...) {
                PQfinish(conn);
                sendError(res, 400, "VALIDATION_ERROR",
                          "Invalid JSON body");
                return;
            }

            if (!body.is_object() || body.empty()) {
                PQfinish(conn);
                sendError(res, 400, "VALIDATION_ERROR",
                          "At least one field is required");
                return;
            }

            for (auto it = body.begin(); it != body.end(); ++it) {
                if (it.key() != "name" &&
                    it.key() != "description" &&
                    it.key() != "isActive") {

                    PQfinish(conn);
                    sendError(res, 400, "VALIDATION_ERROR",
                              "Unknown field: " + it.key());
                    return;
                }
            }

            std::string query =
                "UPDATE hogsmeade.sections SET ";

            std::vector<std::string> parameters;
            std::vector<const char*> values;

            if (body.contains("name")) {
                if (!body["name"].is_string()) {
                    PQfinish(conn);
                    sendError(res, 400, "VALIDATION_ERROR",
                              "Name must be a string");
                    return;
                }

                std::string name =
                    body["name"].get<std::string>();

                if (!validName(name)) {
                    PQfinish(conn);
                    sendError(res, 400, "VALIDATION_ERROR",
                              "Name must contain 1-100 characters");
                    return;
                }

                parameters.push_back(name);

                if (parameters.size() > 1) query += ", ";

                query += "name = $" +
                         std::to_string(parameters.size());
            }

            if (body.contains("description")) {
                const char* value = nullptr;

                if (!body["description"].is_null()) {
                    if (!body["description"].is_string()) {
                        PQfinish(conn);
                        sendError(res, 400, "VALIDATION_ERROR",
                                  "Description must be a string or null");
                        return;
                    }

                    std::string description =
                        body["description"].get<std::string>();

                    if (description.size() > 500) {
                        PQfinish(conn);
                        sendError(res, 400, "VALIDATION_ERROR",
                                  "Description cannot exceed 500 characters");
                        return;
                    }

                    parameters.push_back(description);
                } else {
                    parameters.push_back("");
                }

                if (parameters.size() > 1) query += ", ";

                query += "description = $" +
                         std::to_string(parameters.size());

                if (body["description"].is_null()) {
                    query += "::varchar";
                }
            }

            if (body.contains("isActive")) {
                if (!body["isActive"].is_boolean()) {
                    PQfinish(conn);
                    sendError(res, 400, "VALIDATION_ERROR",
                              "isActive must be boolean");
                    return;
                }

                parameters.push_back(
                    body["isActive"].get<bool>() ? "true" : "false"
                );

                if (parameters.size() > 1) query += ", ";

                query += "is_active = $" +
                         std::to_string(parameters.size()) +
                         "::boolean";
            }

            if (parameters.empty()) {
                PQfinish(conn);
                sendError(res, 400, "VALIDATION_ERROR",
                          "No fields to update");
                return;
            }

            // Для description = null передаём SQL NULL
            for (size_t i = 0; i < parameters.size(); i++) {
                values.push_back(parameters[i].c_str());
            }

            // Если description явно null, заменяем его значение на SQL NULL
            int descriptionIndex = -1;
            int currentIndex = 0;

            for (auto it = body.begin(); it != body.end(); ++it) {
                if (it.key() == "name") {
                    currentIndex++;
                } else if (it.key() == "description") {
                    if (it.value().is_null()) {
                        descriptionIndex = currentIndex;
                    }
                    currentIndex++;
                } else if (it.key() == "isActive") {
                    currentIndex++;
                }
            }

            if (descriptionIndex >= 0 &&
                descriptionIndex < static_cast<int>(values.size())) {
                values[descriptionIndex] = nullptr;
            }

            query += ", updated_at = NOW() "
                     "WHERE id = $" +
                     std::to_string(parameters.size() + 1) +
                     "::uuid "
                     "RETURNING id::text, name, description, is_active";

            values.push_back(id.c_str());

            PGresult* result = PQexecParams(
                conn,
                query.c_str(),
                static_cast<int>(values.size()),
                nullptr,
                values.data(),
                nullptr,
                nullptr,
                0
            );

            if (PQresultStatus(result) != PGRES_TUPLES_OK) {
                std::string sqlState = PQresultErrorField(
                    result, PG_DIAG_SQLSTATE
                ) ? PQresultErrorField(result, PG_DIAG_SQLSTATE) : "";

                PQclear(result);
                PQfinish(conn);

                if (sqlState == "23505") {
                    sendError(res, 409, "SECTION_NAME_ALREADY_EXISTS",
                              "Section with this name already exists");
                } else {
                    sendError(res, 500, "DATABASE_ERROR",
                              "Cannot update section");
                }

                return;
            }

            if (PQntuples(result) == 0) {
                PQclear(result);
                PQfinish(conn);

                sendError(res, 404, "NOT_FOUND",
                          "Section not found");
                return;
            }

            json section = sectionFromRow(result);

            PQclear(result);
            PQfinish(conn);

            res.set_content(
                json{{"data", section}}.dump(4),
                "application/json; charset=utf-8"
            );
        }
    );

    // DELETE /api/v1/sections/{id}
    // Удаление раздела
    server.Delete(
        R"(/api/v1/sections/([0-9a-fA-F-]{36}))",
        [](const httplib::Request& req, httplib::Response& res) {

            PGconn* conn = connectDatabase();

            if (!conn) {
                sendError(res, 500, "DATABASE_ERROR",
                          "Database connection failed");
                return;
            }

            if (!authorizeOperator(req, res, conn)) {
                PQfinish(conn);
                return;
            }

            std::string id = req.matches[1];

            if (!isValidUUID(id)) {
                PQfinish(conn);
                sendError(res, 400, "VALIDATION_ERROR",
                          "Invalid section ID");
                return;
            }

            const char* values[] = {id.c_str()};

            PGresult* result = PQexecParams(
                conn,
                "DELETE FROM hogsmeade.sections "
                "WHERE id = $1::uuid",
                1,
                nullptr,
                values,
                nullptr,
                nullptr,
                0
            );

            if (PQresultStatus(result) != PGRES_COMMAND_OK) {
                std::string sqlState = PQresultErrorField(
                    result, PG_DIAG_SQLSTATE
                ) ? PQresultErrorField(result, PG_DIAG_SQLSTATE) : "";

                PQclear(result);
                PQfinish(conn);

                if (sqlState == "23503") {
                    sendError(res, 409, "RESOURCE_IN_USE",
                              "Section contains items and cannot be deleted");
                } else {
                    sendError(res, 500, "DATABASE_ERROR",
                              "Cannot delete section");
                }

                return;
            }

            bool deleted = std::string(PQcmdTuples(result)) == "1";

            PQclear(result);
            PQfinish(conn);

            if (!deleted) {
                sendError(res, 404, "NOT_FOUND",
                          "Section not found");
                return;
            }

            res.set_content(
                json{
                    {"data", {
                        {"deleted", true}
                    }}
                }.dump(4),
                "application/json; charset=utf-8"
            );
        }
    );

    // POST /api/v1/items
    // Создание товара
    server.Post("/api/v1/items",
        [](const httplib::Request& req, httplib::Response& res) {

            PGconn* conn = connectDatabase();

            if (!conn) {
                sendError(res, 500, "DATABASE_ERROR",
                          "Database connection failed");
                return;
            }

            if (!authorizeOperator(req, res, conn)) {
                PQfinish(conn);
                return;
            }

            json body;

            try {
                body = json::parse(req.body);
            } catch (...) {
                PQfinish(conn);
                sendError(res, 400, "VALIDATION_ERROR",
                          "Invalid JSON body");
                return;
            }

            if (!body.is_object() ||
                !body.contains("sectionId") ||
                !body.contains("title") ||
                !body.contains("authorOrMaker") ||
                !body.contains("price") ||
                !body.contains("stockQuantity")) {

                PQfinish(conn);
                sendError(res, 400, "VALIDATION_ERROR",
                          "Required fields are missing");
                return;
            }

            if (!body["sectionId"].is_string() ||
                !body["title"].is_string() ||
                !body["authorOrMaker"].is_string() ||
                !body["price"].is_number() ||
                !body["stockQuantity"].is_number_integer()) {

                PQfinish(conn);
                sendError(res, 400, "VALIDATION_ERROR",
                          "Invalid field types");
                return;
            }

            std::string sectionId = body["sectionId"];
            std::string title = body["title"];
            std::string author = body["authorOrMaker"];

            double price = body["price"].get<double>();
            int stock = body["stockQuantity"].get<int>();

            bool active = true;

            if (body.contains("isActive")) {
                if (!body["isActive"].is_boolean()) {
                    PQfinish(conn);
                    sendError(res, 400, "VALIDATION_ERROR",
                              "isActive must be boolean");
                    return;
                }

                active = body["isActive"].get<bool>();
            }

            if (!isValidUUID(sectionId) ||
                title.empty() || title.size() > 200 ||
                title.find_first_not_of(" \t\n\r") == std::string::npos ||
                author.empty() || author.size() > 200 ||
                author.find_first_not_of(" \t\n\r") == std::string::npos ||
                price <= 0 || stock < 0) {

                PQfinish(conn);
                sendError(res, 400, "VALIDATION_ERROR",
                          "Invalid item data");
                return;
            }

            std::string priceValue = std::to_string(price);
            std::string stockValue = std::to_string(stock);
            std::string activeValue = active ? "true" : "false";

            const char* values[] = {
                sectionId.c_str(),
                title.c_str(),
                author.c_str(),
                priceValue.c_str(),
                stockValue.c_str(),
                activeValue.c_str()
            };

            PGresult* result = PQexecParams(
                conn,
                "INSERT INTO hogsmeade.items "
                "(section_id, title, author_or_maker, price, "
                "stock_quantity, is_active) "
                "VALUES ($1::uuid, $2, $3, $4::numeric, "
                "$5::integer, $6::boolean) "
                "RETURNING id::text, section_id::text, title, "
                "author_or_maker, price::text, stock_quantity, is_active",
                6,
                nullptr,
                values,
                nullptr,
                nullptr,
                0
            );

            if (PQresultStatus(result) != PGRES_TUPLES_OK) {
                std::string state = PQresultErrorField(
                    result, PG_DIAG_SQLSTATE
                ) ? PQresultErrorField(result, PG_DIAG_SQLSTATE) : "";

                PQclear(result);
                PQfinish(conn);

                if (state == "23503") {
                    sendError(res, 400, "VALIDATION_ERROR",
                              "Section does not exist");
                } else {
                    sendError(res, 500, "DATABASE_ERROR",
                              "Cannot create item");
                }

                return;
            }

            json item = {
                {"id", PQgetvalue(result, 0, 0)},
                {"sectionId", PQgetvalue(result, 0, 1)},
                {"title", PQgetvalue(result, 0, 2)},
                {"authorOrMaker", PQgetvalue(result, 0, 3)},
                {"price", std::stod(PQgetvalue(result, 0, 4))},
                {"stockQuantity", std::stoi(PQgetvalue(result, 0, 5))},
                {"isActive", std::string(PQgetvalue(result, 0, 6)) == "t"}
            };

            PQclear(result);
            PQfinish(conn);

            res.status = 201;
            res.set_content(
                json{{"data", item}}.dump(4),
                "application/json; charset=utf-8"
            );
        }
    );


    // PATCH /api/v1/items/{id}
    // Редактирование товара
    server.Patch(
        R"(/api/v1/items/([0-9a-fA-F-]{36}))",
        [](const httplib::Request& req, httplib::Response& res) {

            PGconn* conn = connectDatabase();

            if (!conn) {
                sendError(res, 500, "DATABASE_ERROR",
                          "Database connection failed");
                return;
            }

            if (!authorizeOperator(req, res, conn)) {
                PQfinish(conn);
                return;
            }

            std::string id = req.matches[1];

            if (!isValidUUID(id)) {
                PQfinish(conn);
                sendError(res, 400, "VALIDATION_ERROR",
                          "Invalid item ID");
                return;
            }

            json body;

            try {
                body = json::parse(req.body);
            } catch (...) {
                PQfinish(conn);
                sendError(res, 400, "VALIDATION_ERROR",
                          "Invalid JSON body");
                return;
            }

            if (!body.is_object() || body.empty()) {
                PQfinish(conn);
                sendError(res, 400, "VALIDATION_ERROR",
                          "At least one field is required");
                return;
            }

            const std::vector<std::string> allowed = {
                "sectionId", "title", "authorOrMaker",
                "price", "stockQuantity", "isActive"
            };

            for (auto it = body.begin(); it != body.end(); ++it) {
                if (std::find(allowed.begin(), allowed.end(), it.key())
                    == allowed.end()) {

                    PQfinish(conn);
                    sendError(res, 400, "VALIDATION_ERROR",
                              "Unknown field: " + it.key());
                    return;
                }
            }

            std::string query = "UPDATE hogsmeade.items SET ";
            std::vector<std::string> params;
            std::vector<const char*> values;

            auto addField = [&](const std::string& column,
                                const std::string& value,
                                const std::string& cast = "") {
                params.push_back(value);

                if (params.size() > 1) {
                    query += ", ";
                }

                query += column + " = $" +
                         std::to_string(params.size()) + cast;
            };

            if (body.contains("sectionId")) {
                if (!body["sectionId"].is_string()) {
                    PQfinish(conn);
                    sendError(res, 400, "VALIDATION_ERROR",
                              "sectionId must be a string");
                    return;
                }

                std::string value = body["sectionId"];

                if (!isValidUUID(value)) {
                    PQfinish(conn);
                    sendError(res, 400, "VALIDATION_ERROR",
                              "Invalid sectionId");
                    return;
                }

                addField("section_id", value, "::uuid");
            }

            if (body.contains("title")) {
                if (!body["title"].is_string()) {
                    PQfinish(conn);
                    sendError(res, 400, "VALIDATION_ERROR",
                              "title must be a string");
                    return;
                }

                std::string value = body["title"];

                if (value.empty() || value.size() > 200 ||
                    value.find_first_not_of(" \t\n\r") == std::string::npos) {

                    PQfinish(conn);
                    sendError(res, 400, "VALIDATION_ERROR",
                              "Invalid title");
                    return;
                }

                addField("title", value);
            }

            if (body.contains("authorOrMaker")) {
                if (!body["authorOrMaker"].is_string()) {
                    PQfinish(conn);
                    sendError(res, 400, "VALIDATION_ERROR",
                              "authorOrMaker must be a string");
                    return;
                }

                std::string value = body["authorOrMaker"];

                if (value.empty() || value.size() > 200 ||
                    value.find_first_not_of(" \t\n\r") == std::string::npos) {

                    PQfinish(conn);
                    sendError(res, 400, "VALIDATION_ERROR",
                              "Invalid authorOrMaker");
                    return;
                }

                addField("author_or_maker", value);
            }

            if (body.contains("price")) {
                if (!body["price"].is_number()) {
                    PQfinish(conn);
                    sendError(res, 400, "VALIDATION_ERROR",
                              "price must be a number");
                    return;
                }

                double price = body["price"].get<double>();

                if (price <= 0 || price > 99999999.99) {
                    PQfinish(conn);
                    sendError(res, 400, "VALIDATION_ERROR",
                              "Invalid price");
                    return;
                }

                addField("price", std::to_string(price), "::numeric");
            }

            if (body.contains("stockQuantity")) {
                if (!body["stockQuantity"].is_number_integer()) {
                    PQfinish(conn);
                    sendError(res, 400, "VALIDATION_ERROR",
                              "stockQuantity must be an integer");
                    return;
                }

                int stock = body["stockQuantity"].get<int>();

                if (stock < 0) {
                    PQfinish(conn);
                    sendError(res, 400, "VALIDATION_ERROR",
                              "stockQuantity cannot be negative");
                    return;
                }

                addField("stock_quantity", std::to_string(stock), "::integer");
            }

            if (body.contains("isActive")) {
                if (!body["isActive"].is_boolean()) {
                    PQfinish(conn);
                    sendError(res, 400, "VALIDATION_ERROR",
                              "isActive must be boolean");
                    return;
                }

                addField(
                    "is_active",
                    body["isActive"].get<bool>() ? "true" : "false",
                    "::boolean"
                );
            }

            for (const auto& param : params) {
                values.push_back(param.c_str());
            }

            query += ", updated_at = NOW() WHERE id = $" +
                     std::to_string(params.size() + 1) +
                     "::uuid RETURNING id::text, section_id::text, "
                     "title, author_or_maker, price::text, "
                     "stock_quantity, is_active";

            values.push_back(id.c_str());

            PGresult* result = PQexecParams(
                conn,
                query.c_str(),
                static_cast<int>(values.size()),
                nullptr,
                values.data(),
                nullptr,
                nullptr,
                0
            );

            if (PQresultStatus(result) != PGRES_TUPLES_OK) {
                std::string state = PQresultErrorField(
                    result, PG_DIAG_SQLSTATE
                ) ? PQresultErrorField(result, PG_DIAG_SQLSTATE) : "";

                PQclear(result);
                PQfinish(conn);

                if (state == "23503") {
                    sendError(res, 400, "VALIDATION_ERROR",
                              "Section does not exist");
                } else {
                    sendError(res, 500, "DATABASE_ERROR",
                              "Cannot update item");
                }

                return;
            }

            if (PQntuples(result) == 0) {
                PQclear(result);
                PQfinish(conn);
                sendError(res, 404, "NOT_FOUND", "Item not found");
                return;
            }

            json item = {
                {"id", PQgetvalue(result, 0, 0)},
                {"sectionId", PQgetvalue(result, 0, 1)},
                {"title", PQgetvalue(result, 0, 2)},
                {"authorOrMaker", PQgetvalue(result, 0, 3)},
                {"price", std::stod(PQgetvalue(result, 0, 4))},
                {"stockQuantity", std::stoi(PQgetvalue(result, 0, 5))},
                {"isActive", std::string(PQgetvalue(result, 0, 6)) == "t"}
            };

            PQclear(result);
            PQfinish(conn);

            res.set_content(
                json{{"data", item}}.dump(4),
                "application/json; charset=utf-8"
            );
        }
    );


    // DELETE /api/v1/items/{id}
    // Удаление товара
    server.Delete(
        R"(/api/v1/items/([0-9a-fA-F-]{36}))",
        [](const httplib::Request& req, httplib::Response& res) {

            PGconn* conn = connectDatabase();

            if (!conn) {
                sendError(res, 500, "DATABASE_ERROR",
                          "Database connection failed");
                return;
            }

            if (!authorizeOperator(req, res, conn)) {
                PQfinish(conn);
                return;
            }

            std::string id = req.matches[1];

            if (!isValidUUID(id)) {
                PQfinish(conn);
                sendError(res, 400, "VALIDATION_ERROR",
                          "Invalid item ID");
                return;
            }

            const char* values[] = {id.c_str()};

            PGresult* result = PQexecParams(
                conn,
                "DELETE FROM hogsmeade.items WHERE id = $1::uuid",
                1,
                nullptr,
                values,
                nullptr,
                nullptr,
                0
            );

            if (PQresultStatus(result) != PGRES_COMMAND_OK) {
                std::string state = PQresultErrorField(
                    result, PG_DIAG_SQLSTATE
                ) ? PQresultErrorField(result, PG_DIAG_SQLSTATE) : "";

                PQclear(result);
                PQfinish(conn);

                if (state == "23503") {
                    sendError(res, 409, "RESOURCE_IN_USE",
                              "Item is used in orders and cannot be deleted");
                } else {
                    sendError(res, 500, "DATABASE_ERROR",
                              "Cannot delete item");
                }

                return;
            }

            bool deleted = std::string(PQcmdTuples(result)) == "1";

            PQclear(result);
            PQfinish(conn);

            if (!deleted) {
                sendError(res, 404, "NOT_FOUND", "Item not found");
                return;
            }

            res.set_content(
                json{{"data", {{"deleted", true}}}}.dump(4),
                "application/json; charset=utf-8"
            );
        }
    );


    // ---------------- AUTH: регистрация, подтверждение, вход, восстановление ----------------
    server.Post("/api/v1/auth/register", [](const httplib::Request& req, httplib::Response& res) {
        json b; try { b = json::parse(req.body); } catch (...) { sendError(res,400,"VALIDATION_ERROR","Invalid JSON"); return; }
        if (!b.is_object() || !b.contains("email") || !b["email"].is_string() ||
            !b.contains("password") || !b["password"].is_string() ||
            !b.contains("fullName") || !b["fullName"].is_string()) {
            sendError(res,400,"VALIDATION_ERROR","email, password and fullName are required"); return;
        }
        std::string email=lowerString(b["email"]), password=b["password"], fullName=b["fullName"];
        if (!validEmail(email) || !validPassword(password) || fullName.empty() || fullName.size()>200 ||
            fullName.find_first_not_of(" \t\r\n")==std::string::npos) {
            sendError(res,400,"VALIDATION_ERROR","Invalid email, password or fullName"); return;
        }
        if (req.has_header("X-User-Id")) {
            PGconn* c=connectDatabase(); if(c) { AuthAccount a; httplib::Response tmp;
                bool ok=loadAuthenticatedAccount(req,tmp,c,a); PQfinish(c);
                if(ok) { sendError(res,403,"ALREADY_AUTHENTICATED","Log out before registering"); return; }
            }
        }
        std::string hash=hashPassword(password); if(hash.empty()){sendError(res,500,"PASSWORD_ERROR","Cannot hash password");return;}
        PGconn* c=connectDatabase(); if(!c){sendError(res,500,"DATABASE_ERROR","Database connection failed");return;}
        const char* v[]={email.c_str(),hash.c_str(),fullName.c_str()};
        PGresult* r=PQexecParams(c,"INSERT INTO hogsmeade.accounts(email,password_hash,full_name,role,email_confirmed) VALUES($1,$2,$3,'USER',FALSE) RETURNING id::text,email",3,nullptr,v,nullptr,nullptr,0);
        if(PQresultStatus(r)!=PGRES_TUPLES_OK){std::string st=PQresultErrorField(r,PG_DIAG_SQLSTATE)?PQresultErrorField(r,PG_DIAG_SQLSTATE):"";PQclear(r);PQfinish(c);if(st=="23505")sendError(res,409,"EMAIL_ALREADY_EXISTS","Email already exists");else sendError(res,500,"DATABASE_ERROR","Cannot register account");return;}
        json data={{"accountId",PQgetvalue(r,0,0)},{"email",PQgetvalue(r,0,1)}};PQclear(r);PQfinish(c);res.status=201;res.set_content(json{{"data",data}}.dump(4),"application/json; charset=utf-8");
    });

    server.Post("/api/v1/auth/confirm-email", [](const httplib::Request& req, httplib::Response& res) {
        json b;try{b=json::parse(req.body);}catch(...){sendError(res,400,"VALIDATION_ERROR","Invalid JSON");return;}
        if(!b.is_object()||!b.contains("email")||!b["email"].is_string()){sendError(res,400,"VALIDATION_ERROR","email is required");return;}
        std::string email=lowerString(b["email"]);if(!validEmail(email)){sendError(res,400,"VALIDATION_ERROR","Invalid email");return;}
        if(req.has_header("X-User-Id")){PGconn*existing=connectDatabase();if(existing){AuthAccount current;httplib::Response tmp;if(loadAuthenticatedAccount(req,tmp,existing,current)){PQfinish(existing);sendError(res,403,"ALREADY_AUTHENTICATED","Log out before confirming email");return;}PQfinish(existing);}}
        PGconn*c=connectDatabase();if(!c){sendError(res,500,"DATABASE_ERROR","Database connection failed");return;}const char*v[]={email.c_str()};
        PGresult*r=PQexecParams(c,"SELECT email_confirmed FROM hogsmeade.accounts WHERE email=$1",1,nullptr,v,nullptr,nullptr,0);
        if(PQresultStatus(r)!=PGRES_TUPLES_OK||PQntuples(r)==0){PQclear(r);PQfinish(c);sendError(res,404,"ACCOUNT_NOT_FOUND","Account not found");return;}
        bool already=std::string(PQgetvalue(r,0,0))=="t";PQclear(r);if(already){PQfinish(c);sendError(res,409,"EMAIL_ALREADY_CONFIRMED","Email is already confirmed");return;}
        r=PQexecParams(c,"UPDATE hogsmeade.accounts SET email_confirmed=TRUE WHERE email=$1",1,nullptr,v,nullptr,nullptr,0);bool ok=PQresultStatus(r)==PGRES_COMMAND_OK;PQclear(r);PQfinish(c);if(!ok){sendError(res,500,"DATABASE_ERROR","Cannot confirm email");return;}
        res.set_content(json{{"data",{{"emailConfirmed",true}}}}.dump(4),"application/json; charset=utf-8");
    });

    server.Post("/api/v1/auth/login", [](const httplib::Request& req, httplib::Response& res) {
        json b;try{b=json::parse(req.body);}catch(...){sendError(res,400,"VALIDATION_ERROR","Invalid JSON");return;}
        if(!b.is_object()||!b.contains("email")||!b["email"].is_string()||!b.contains("password")||!b["password"].is_string()){sendError(res,400,"VALIDATION_ERROR","email and password are required");return;}
        std::string email=lowerString(b["email"]),password=b["password"];if(!validEmail(email)||password.empty()){sendError(res,400,"VALIDATION_ERROR","Invalid credentials format");return;}
        if(req.has_header("X-User-Id")){PGconn*existing=connectDatabase();if(existing){AuthAccount current;httplib::Response tmp;if(loadAuthenticatedAccount(req,tmp,existing,current)){PQfinish(existing);sendError(res,403,"ALREADY_AUTHENTICATED","Account is already logged in");return;}PQfinish(existing);}}
        PGconn*c=connectDatabase();if(!c){sendError(res,500,"DATABASE_ERROR","Database connection failed");return;}const char*v[]={email.c_str()};
        PGresult*r=PQexecParams(c,"SELECT id::text,password_hash,role,email_confirmed,is_blocked,full_name FROM hogsmeade.accounts WHERE email=$1",1,nullptr,v,nullptr,nullptr,0);
        if(PQresultStatus(r)!=PGRES_TUPLES_OK||PQntuples(r)==0){PQclear(r);PQfinish(c);sendError(res,401,"INVALID_CREDENTIALS","Email or password is incorrect");return;}
        std::string id=PQgetvalue(r,0,0),stored=PQgetvalue(r,0,1),role=PQgetvalue(r,0,2),fullName=PQgetvalue(r,0,5);bool confirmed=std::string(PQgetvalue(r,0,3))=="t",blocked=std::string(PQgetvalue(r,0,4))=="t";PQclear(r);
        if(blocked){PQfinish(c);sendError(res,403,"ACCOUNT_BLOCKED","Account is blocked");return;}if(!confirmed){PQfinish(c);sendError(res,403,"EMAIL_NOT_CONFIRMED","Email is not confirmed");return;}if(!verifyPassword(password,stored)){PQfinish(c);sendError(res,401,"INVALID_CREDENTIALS","Email or password is incorrect");return;}
        const char* u[]={id.c_str()};r=PQexecParams(c,"UPDATE hogsmeade.accounts SET is_logged_in=TRUE WHERE id=$1::uuid",1,nullptr,u,nullptr,nullptr,0);bool ok=PQresultStatus(r)==PGRES_COMMAND_OK;PQclear(r);PQfinish(c);if(!ok){sendError(res,500,"DATABASE_ERROR","Cannot log in");return;}
        res.set_content(json{{"data",{{"id",id},{"email",email},{"fullName",fullName},{"role",role}}}}.dump(4),"application/json; charset=utf-8");
    });

    server.Post("/api/v1/auth/password-reset", [](const httplib::Request& req, httplib::Response& res) {
        json b;try{b=json::parse(req.body);}catch(...){sendError(res,400,"VALIDATION_ERROR","Invalid JSON");return;}
        if(!b.is_object()||!b.contains("email")||!b["email"].is_string()||!b.contains("newPassword")||!b["newPassword"].is_string()){sendError(res,400,"VALIDATION_ERROR","email and newPassword are required");return;}
        std::string email=lowerString(b["email"]),password=b["newPassword"];if(!validEmail(email)||!validPassword(password)){sendError(res,400,"VALIDATION_ERROR","Invalid email or weak password");return;}
        if(req.has_header("X-User-Id")){PGconn*c=connectDatabase();if(c){AuthAccount a;httplib::Response tmp;if(loadAuthenticatedAccount(req,tmp,c,a)){PQfinish(c);sendError(res,403,"ALREADY_AUTHENTICATED","Log out before resetting password");return;}PQfinish(c);}}
        std::string hash=hashPassword(password);if(hash.empty()){sendError(res,500,"PASSWORD_ERROR","Cannot hash password");return;}PGconn*c=connectDatabase();if(!c){sendError(res,500,"DATABASE_ERROR","Database connection failed");return;}const char*v[]={email.c_str()};
        const char* vv[]={email.c_str(),hash.c_str()};PGresult*r=PQexecParams(c,"SELECT email_confirmed FROM hogsmeade.accounts WHERE email=$1",1,nullptr,v,nullptr,nullptr,0);
        if(PQresultStatus(r)!=PGRES_TUPLES_OK||PQntuples(r)==0){PQclear(r);PQfinish(c);sendError(res,404,"ACCOUNT_NOT_FOUND","Account not found");return;}
        bool confirmed=std::string(PQgetvalue(r,0,0))=="t";PQclear(r);if(!confirmed){PQfinish(c);sendError(res,403,"EMAIL_NOT_CONFIRMED","Email is not confirmed");return;}
        r=PQexecParams(c,"UPDATE hogsmeade.accounts SET password_hash=$2,is_logged_in=FALSE WHERE email=$1",2,nullptr,vv,nullptr,nullptr,0);bool ok=PQresultStatus(r)==PGRES_COMMAND_OK;PQclear(r);PQfinish(c);if(!ok){sendError(res,500,"DATABASE_ERROR","Cannot reset password");return;}res.set_content(json{{"data",{{"passwordChanged",true}}}}.dump(4),"application/json; charset=utf-8");
    });

    server.Post("/api/v1/auth/logout", [](const httplib::Request& req, httplib::Response& res) {
        PGconn*c=connectDatabase();if(!c){sendError(res,500,"DATABASE_ERROR","Database connection failed");return;}if(!req.has_header("X-User-Id")||!isValidUUID(req.get_header_value("X-User-Id"))){PQfinish(c);sendError(res,401,"UNAUTHORIZED","Valid X-User-Id is required");return;}std::string id=req.get_header_value("X-User-Id");const char*v[]={id.c_str()};PGresult*r=PQexecParams(c,"UPDATE hogsmeade.accounts SET is_logged_in=FALSE WHERE id=$1::uuid AND is_logged_in=TRUE RETURNING id",1,nullptr,v,nullptr,nullptr,0);bool ok=PQresultStatus(r)==PGRES_TUPLES_OK&&PQntuples(r)>0;PQclear(r);PQfinish(c);if(!ok){sendError(res,401,"UNAUTHORIZED","Account not logged in");return;}res.set_content(json{{"data",{{"loggedOut",true}}}}.dump(4),"application/json; charset=utf-8");
    });

    server.Get("/api/v1/account", [](const httplib::Request& req, httplib::Response& res) {
        PGconn*c=connectDatabase();if(!c){sendError(res,500,"DATABASE_ERROR","Database connection failed");return;}AuthAccount a;if(!loadAuthenticatedAccount(req,res,c,a)){PQfinish(c);return;}PQfinish(c);res.set_content(json{{"data",{{"id",a.id},{"email",a.email},{"fullName",a.fullName},{"role",a.role}}}}.dump(4),"application/json; charset=utf-8");
    });

    // ---------------- Заказы ----------------
    const std::string orderSelect =
        "SELECT o.id::text,o.item_id::text,i.title,o.quantity,o.discount_percent,"
        "o.total_price::text,o.status_code,o.created_at::text,o.account_id::text "
        "FROM hogsmeade.orders o JOIN hogsmeade.items i ON i.id=o.item_id ";

    server.Get("/api/v1/orders/my", [orderSelect](const httplib::Request& req, httplib::Response& res) {
        PGconn*c=connectDatabase();if(!c){sendError(res,500,"DATABASE_ERROR","Database connection failed");return;}AuthAccount a;if(!loadAuthenticatedAccount(req,res,c,a)){PQfinish(c);return;}if(!requireRole(a,res,{"USER","OPERATOR"})){PQfinish(c);return;}const char*v[]={a.id.c_str()};std::string q=orderSelect+"WHERE o.account_id=$1::uuid ORDER BY o.created_at DESC";PGresult*r=PQexecParams(c,q.c_str(),1,nullptr,v,nullptr,nullptr,0);if(PQresultStatus(r)!=PGRES_TUPLES_OK){PQclear(r);PQfinish(c);sendError(res,500,"DATABASE_ERROR","Cannot get orders");return;}json arr=json::array();for(int i=0;i<PQntuples(r);++i)arr.push_back(orderFromRow(r,i,false));PQclear(r);PQfinish(c);res.set_content(json{{"data",arr}}.dump(4),"application/json; charset=utf-8");
    });

    server.Get("/api/v1/orders", [orderSelect](const httplib::Request& req, httplib::Response& res) {
        PGconn*c=connectDatabase();if(!c){sendError(res,500,"DATABASE_ERROR","Database connection failed");return;}AuthAccount a;if(!loadAuthenticatedAccount(req,res,c,a)){PQfinish(c);return;}if(!requireRole(a,res,{"OPERATOR"})){PQfinish(c);return;}std::string status=req.has_param("status")?req.get_param_value("status"):"";std::string q=orderSelect;PGresult*r=nullptr;if(!status.empty()){if(status!="NEW"&&status!="READY"&&status!="COMPLETED"&&status!="CANCELLED"){PQfinish(c);sendError(res,400,"VALIDATION_ERROR","Invalid status");return;}q+="WHERE o.status_code=$1 ORDER BY o.created_at DESC";const char*v[]={status.c_str()};r=PQexecParams(c,q.c_str(),1,nullptr,v,nullptr,nullptr,0);}else{q+="ORDER BY o.created_at DESC";r=PQexec(c,q.c_str());}if(PQresultStatus(r)!=PGRES_TUPLES_OK){PQclear(r);PQfinish(c);sendError(res,500,"DATABASE_ERROR","Cannot get orders");return;}json arr=json::array();for(int i=0;i<PQntuples(r);++i)arr.push_back(orderFromRow(r,i,true));PQclear(r);PQfinish(c);res.set_content(json{{"data",arr}}.dump(4),"application/json; charset=utf-8");
    });

    server.Post("/api/v1/orders", [](const httplib::Request& req, httplib::Response& res) {
        json b;try{b=json::parse(req.body);}catch(...){sendError(res,400,"VALIDATION_ERROR","Invalid JSON");return;}if(!b.is_object()||!b.contains("itemId")||!b["itemId"].is_string()||!b.contains("quantity")||!b["quantity"].is_number_integer()){sendError(res,400,"VALIDATION_ERROR","itemId and integer quantity are required");return;}std::string itemId=b["itemId"];int qty=b["quantity"];if(!isValidUUID(itemId)||qty<1||qty>10){sendError(res,400,"VALIDATION_ERROR","Invalid itemId or quantity");return;}
        PGconn*c=connectDatabase();if(!c){sendError(res,500,"DATABASE_ERROR","Database connection failed");return;}AuthAccount a;if(!loadAuthenticatedAccount(req,res,c,a)){PQfinish(c);return;}if(!requireRole(a,res,{"USER","OPERATOR"})){PQfinish(c);return;}std::string buyer=a.id;if(b.contains("accountId")){if(!b["accountId"].is_string()||!isValidUUID(b["accountId"])){PQfinish(c);sendError(res,400,"VALIDATION_ERROR","Invalid accountId");return;}if(a.role!="OPERATOR"&&b["accountId"]!=a.id){PQfinish(c);sendError(res,403,"FORBIDDEN","Users can order only for themselves");return;}buyer=b["accountId"].get<std::string>();}
        PGresult* beginResult=PQexec(c,"BEGIN");bool began=beginResult&&PQresultStatus(beginResult)==PGRES_COMMAND_OK;if(beginResult)PQclear(beginResult);if(!began){PQfinish(c);sendError(res,500,"DATABASE_ERROR","Cannot begin transaction");return;}const char* bv[]={buyer.c_str()};PGresult*br=PQexecParams(c,"SELECT role,is_blocked FROM hogsmeade.accounts WHERE id=$1::uuid",1,nullptr,bv,nullptr,nullptr,0);if(PQresultStatus(br)!=PGRES_TUPLES_OK||PQntuples(br)==0||std::string(PQgetvalue(br,0,0))!="USER"||std::string(PQgetvalue(br,0,1))=="t"){PQclear(br);PQexec(c,"ROLLBACK");PQfinish(c);sendError(res,404,"NOT_FOUND","Customer not found or unavailable");return;}PQclear(br);
        const char* iv[]={itemId.c_str()};PGresult*ir=PQexecParams(c,"SELECT title,price::text,stock_quantity FROM hogsmeade.items i JOIN hogsmeade.sections s ON s.id=i.section_id WHERE i.id=$1::uuid AND i.is_active=TRUE AND s.is_active=TRUE FOR UPDATE OF i",1,nullptr,iv,nullptr,nullptr,0);if(PQresultStatus(ir)!=PGRES_TUPLES_OK||PQntuples(ir)==0){PQclear(ir);PQexec(c,"ROLLBACK");PQfinish(c);sendError(res,404,"NOT_FOUND","Active item not found");return;}std::string title=PQgetvalue(ir,0,0),priceText=PQgetvalue(ir,0,1);int stock=std::stoi(PQgetvalue(ir,0,2));double price=std::stod(priceText);PQclear(ir);if(stock<qty){PQexec(c,"ROLLBACK");PQfinish(c);sendError(res,409,"INSUFFICIENT_STOCK","Not enough stock");return;}
        const char* cv[]={buyer.c_str()};PGresult*cr=PQexecParams(c,"SELECT COUNT(*) FROM hogsmeade.orders WHERE account_id=$1::uuid AND status_code='COMPLETED'",1,nullptr,cv,nullptr,nullptr,0);int completed=std::stoi(PQgetvalue(cr,0,0));PQclear(cr);int discount=completed>=10?10:(completed>=3?5:0);double total=std::round(price*qty*(100-discount))/100.0;std::string qtyS=std::to_string(qty),discS=std::to_string(discount),totalS=std::to_string(total);const char* ov[]={itemId.c_str(),buyer.c_str(),qtyS.c_str(),discS.c_str(),totalS.c_str()};PGresult*orr=PQexecParams(c,"INSERT INTO hogsmeade.orders(item_id,account_id,status_code,quantity,discount_percent,total_price) VALUES($1::uuid,$2::uuid,'NEW',$3::int,$4::smallint,$5::numeric) RETURNING id::text,created_at::text",5,nullptr,ov,nullptr,nullptr,0);if(PQresultStatus(orr)!=PGRES_TUPLES_OK){PQclear(orr);PQexec(c,"ROLLBACK");PQfinish(c);sendError(res,500,"DATABASE_ERROR","Cannot create order");return;}std::string orderId=PQgetvalue(orr,0,0),created=PQgetvalue(orr,0,1);PQclear(orr);const char* uv[]={qtyS.c_str(),itemId.c_str()};PGresult*ur=PQexecParams(c,"UPDATE hogsmeade.items SET stock_quantity=stock_quantity-$1::int WHERE id=$2::uuid",2,nullptr,uv,nullptr,nullptr,0);bool updateOk=PQresultStatus(ur)==PGRES_COMMAND_OK;PQclear(ur);PGresult* commitResult=PQexec(c,"COMMIT");bool commitOk=PQresultStatus(commitResult)==PGRES_COMMAND_OK;PQclear(commitResult);if(!updateOk||!commitOk){PGresult* rb=PQexec(c,"ROLLBACK");if(rb)PQclear(rb);PQfinish(c);sendError(res,500,"DATABASE_ERROR","Cannot finalize order");return;}PQfinish(c);res.status=201;res.set_content(json{{"data",{{"id",orderId},{"itemId",itemId},{"itemTitle",title},{"quantity",qty},{"discountPercent",discount},{"totalPrice",total},{"status","NEW"},{"createdAt",created}}}}.dump(4),"application/json; charset=utf-8");
    });

    server.Post(R"(/api/v1/orders/([0-9a-fA-F-]{36})/cancel)", [](const httplib::Request& req, httplib::Response& res) {
        std::string id=req.matches[1];if(!isValidUUID(id)){sendError(res,400,"VALIDATION_ERROR","Invalid order ID");return;}PGconn*c=connectDatabase();if(!c){sendError(res,500,"DATABASE_ERROR","Database connection failed");return;}AuthAccount a;if(!loadAuthenticatedAccount(req,res,c,a)){PQfinish(c);return;}if(!requireRole(a,res,{"USER","OPERATOR"})){PQfinish(c);return;}PGresult* beginResult=PQexec(c,"BEGIN");bool began=beginResult&&PQresultStatus(beginResult)==PGRES_COMMAND_OK;if(beginResult)PQclear(beginResult);if(!began){PQfinish(c);sendError(res,500,"DATABASE_ERROR","Cannot begin transaction");return;}const char*v[]={id.c_str()};PGresult*r=PQexecParams(c,"SELECT account_id::text,item_id::text,quantity,status_code FROM hogsmeade.orders WHERE id=$1::uuid FOR UPDATE",1,nullptr,v,nullptr,nullptr,0);if(PQresultStatus(r)!=PGRES_TUPLES_OK||PQntuples(r)==0){PQclear(r);PQexec(c,"ROLLBACK");PQfinish(c);sendError(res,404,"NOT_FOUND","Order not found");return;}std::string buyer=PQgetvalue(r,0,0),item=PQgetvalue(r,0,1),status=PQgetvalue(r,0,3);int qty=std::stoi(PQgetvalue(r,0,2));PQclear(r);if(a.role=="USER"&&buyer!=a.id){PQexec(c,"ROLLBACK");PQfinish(c);sendError(res,403,"FORBIDDEN","Cannot cancel another user's order");return;}if(status!="NEW"){PQexec(c,"ROLLBACK");PQfinish(c);sendError(res,409,"ORDER_NOT_CANCELLABLE","Only NEW orders can be cancelled");return;}std::string qtyText=std::to_string(qty);const char*uv[]={qtyText.c_str(),item.c_str()};PGresult*ur=PQexecParams(c,"UPDATE hogsmeade.items SET stock_quantity=stock_quantity+$1::int WHERE id=$2::uuid",2,nullptr,uv,nullptr,nullptr,0);bool stockOk=PQresultStatus(ur)==PGRES_COMMAND_OK;PQclear(ur);if(!stockOk){PGresult*rb=PQexec(c,"ROLLBACK");if(rb)PQclear(rb);PQfinish(c);sendError(res,500,"DATABASE_ERROR","Cannot restore stock");return;}PGresult*sr=PQexecParams(c,"UPDATE hogsmeade.orders SET status_code='CANCELLED' WHERE id=$1::uuid",1,nullptr,v,nullptr,nullptr,0);bool ok=PQresultStatus(sr)==PGRES_COMMAND_OK;PQclear(sr);PGresult*commit=PQexec(c,ok?"COMMIT":"ROLLBACK");bool committed=commit&&PQresultStatus(commit)==PGRES_COMMAND_OK;if(commit)PQclear(commit);if(!ok||!committed){PQfinish(c);sendError(res,500,"DATABASE_ERROR","Cannot cancel order");return;}PGresult*detail=PQexecParams(c,"SELECT o.id::text,o.item_id::text,i.title,o.quantity,o.discount_percent,o.total_price::text,o.status_code,o.created_at::text FROM hogsmeade.orders o JOIN hogsmeade.items i ON i.id=o.item_id WHERE o.id=$1::uuid",1,nullptr,v,nullptr,nullptr,0);if(PQresultStatus(detail)!=PGRES_TUPLES_OK||PQntuples(detail)==0){PQclear(detail);PQfinish(c);sendError(res,500,"DATABASE_ERROR","Cannot read cancelled order");return;}json data=orderFromRow(detail,0,false);PQclear(detail);PQfinish(c);res.set_content(json{{"data",data}}.dump(4),"application/json; charset=utf-8");
    });

    server.Patch(R"(/api/v1/orders/([0-9a-fA-F-]{36})/status)", [](const httplib::Request& req, httplib::Response& res) {
        std::string id=req.matches[1];if(!isValidUUID(id)){sendError(res,400,"VALIDATION_ERROR","Invalid order ID");return;}json b;try{b=json::parse(req.body);}catch(...){sendError(res,400,"VALIDATION_ERROR","Invalid JSON");return;}if(!b.is_object()||!b.contains("status")||!b["status"].is_string()){sendError(res,400,"VALIDATION_ERROR","status is required");return;}std::string next=b["status"];if(next!="READY"&&next!="COMPLETED"){sendError(res,400,"VALIDATION_ERROR","status must be READY or COMPLETED");return;}PGconn*c=connectDatabase();if(!c){sendError(res,500,"DATABASE_ERROR","Database connection failed");return;}AuthAccount a;if(!loadAuthenticatedAccount(req,res,c,a)){PQfinish(c);return;}if(!requireRole(a,res,{"OPERATOR"})){PQfinish(c);return;}const char*v[]={id.c_str(),next.c_str()};PGresult*r=PQexecParams(c,"UPDATE hogsmeade.orders SET status_code=$2 WHERE id=$1::uuid AND (($2='READY' AND status_code='NEW') OR ($2='COMPLETED' AND status_code='READY')) RETURNING id",2,nullptr,v,nullptr,nullptr,0);if(PQresultStatus(r)!=PGRES_TUPLES_OK){PQclear(r);PQfinish(c);sendError(res,500,"DATABASE_ERROR","Cannot update order");return;}bool ok=PQntuples(r)>0;PQclear(r);if(!ok){PQfinish(c);sendError(res,409,"ORDER_STATUS_CONFLICT","Order not found or invalid status transition");return;}PGresult*detail=PQexecParams(c,"SELECT o.id::text,o.item_id::text,i.title,o.quantity,o.discount_percent,o.total_price::text,o.status_code,o.created_at::text FROM hogsmeade.orders o JOIN hogsmeade.items i ON i.id=o.item_id WHERE o.id=$1::uuid",1,nullptr,v,nullptr,nullptr,0);if(PQresultStatus(detail)!=PGRES_TUPLES_OK||PQntuples(detail)==0){PQclear(detail);PQfinish(c);sendError(res,500,"DATABASE_ERROR","Cannot read updated order");return;}json data=orderFromRow(detail,0,false);PQclear(detail);PQfinish(c);res.set_content(json{{"data",data}}.dump(4),"application/json; charset=utf-8");
    });

    // ---------------- Профиль пользователя ----------------
    server.Patch(R"(/api/v1/accounts/([0-9a-fA-F-]{36}))", [](const httplib::Request& req, httplib::Response& res) {
        std::string id=req.matches[1];if(!isValidUUID(id)){sendError(res,400,"VALIDATION_ERROR","Invalid account ID");return;}json b;try{b=json::parse(req.body);}catch(...){sendError(res,400,"VALIDATION_ERROR","Invalid JSON");return;}if(!b.is_object()||b.size()!=1||!b.contains("fullName")||!b["fullName"].is_string()){sendError(res,400,"VALIDATION_ERROR","Only fullName can be changed");return;}std::string name=b["fullName"];if(name.empty()||name.size()>200||name.find_first_not_of(" \t\r\n")==std::string::npos){sendError(res,400,"VALIDATION_ERROR","Invalid fullName");return;}PGconn*c=connectDatabase();if(!c){sendError(res,500,"DATABASE_ERROR","Database connection failed");return;}AuthAccount a;if(!loadAuthenticatedAccount(req,res,c,a)){PQfinish(c);return;}if(a.role=="USER"&&a.id!=id){PQfinish(c);sendError(res,403,"FORBIDDEN","Users can edit only their own profile");return;}if(a.role!="USER"&&a.role!="OPERATOR"){PQfinish(c);sendError(res,403,"FORBIDDEN","Insufficient permissions");return;}const char*v[]={id.c_str(),name.c_str()};PGresult*r=PQexecParams(c,"UPDATE hogsmeade.accounts SET full_name=$2 WHERE id=$1::uuid AND ($1::uuid=$1::uuid) AND (role='USER') RETURNING id::text,email,full_name,role",2,nullptr,v,nullptr,nullptr,0);if(PQresultStatus(r)!=PGRES_TUPLES_OK||PQntuples(r)==0){PQclear(r);PQfinish(c);sendError(res,404,"NOT_FOUND","User account not found");return;}json d={{"id",PQgetvalue(r,0,0)},{"email",PQgetvalue(r,0,1)},{"fullName",PQgetvalue(r,0,2)},{"role",PQgetvalue(r,0,3)}};PQclear(r);PQfinish(c);res.set_content(json{{"data",d}}.dump(4),"application/json; charset=utf-8");
    });

    // ---------------- Администрирование операторов ----------------
    server.Get("/api/v1/operators", [](const httplib::Request& req, httplib::Response& res) {
        PGconn*c=connectDatabase();if(!c){sendError(res,500,"DATABASE_ERROR","Database connection failed");return;}AuthAccount a;if(!loadAuthenticatedAccount(req,res,c,a)){PQfinish(c);return;}if(!requireRole(a,res,{"ADMIN"})){PQfinish(c);return;}PGresult*r=PQexec(c,"SELECT id::text,email,full_name,role,is_blocked FROM hogsmeade.accounts WHERE role='OPERATOR' ORDER BY email");if(PQresultStatus(r)!=PGRES_TUPLES_OK){PQclear(r);PQfinish(c);sendError(res,500,"DATABASE_ERROR","Cannot get operators");return;}json arr=json::array();for(int i=0;i<PQntuples(r);++i)arr.push_back({{"id",PQgetvalue(r,i,0)},{"email",PQgetvalue(r,i,1)},{"fullName",PQgetvalue(r,i,2)},{"role",PQgetvalue(r,i,3)},{"isBlocked",std::string(PQgetvalue(r,i,4))=="t"}});PQclear(r);PQfinish(c);res.set_content(json{{"data",arr}}.dump(4),"application/json; charset=utf-8");
    });

    server.Post("/api/v1/operators", [](const httplib::Request& req, httplib::Response& res) {
        json b;try{b=json::parse(req.body);}catch(...){sendError(res,400,"VALIDATION_ERROR","Invalid JSON");return;}if(!b.is_object()||!b.contains("email")||!b["email"].is_string()||!b.contains("password")||!b["password"].is_string()||!b.contains("fullName")||!b["fullName"].is_string()){sendError(res,400,"VALIDATION_ERROR","email, password and fullName are required");return;}std::string email=lowerString(b["email"]),pass=b["password"],name=b["fullName"];if(!validEmail(email)||!validPassword(pass)||name.empty()||name.size()>200){sendError(res,400,"VALIDATION_ERROR","Invalid operator data");return;}PGconn*c=connectDatabase();if(!c){sendError(res,500,"DATABASE_ERROR","Database connection failed");return;}AuthAccount a;if(!loadAuthenticatedAccount(req,res,c,a)){PQfinish(c);return;}if(!requireRole(a,res,{"ADMIN"})){PQfinish(c);return;}std::string hash=hashPassword(pass);const char*v[]={email.c_str(),hash.c_str(),name.c_str()};PGresult*r=PQexecParams(c,"INSERT INTO hogsmeade.accounts(email,password_hash,full_name,role,email_confirmed) VALUES($1,$2,$3,'OPERATOR',TRUE) RETURNING id::text,email,full_name,is_blocked",3,nullptr,v,nullptr,nullptr,0);if(PQresultStatus(r)!=PGRES_TUPLES_OK){std::string st=PQresultErrorField(r,PG_DIAG_SQLSTATE)?PQresultErrorField(r,PG_DIAG_SQLSTATE):"";PQclear(r);PQfinish(c);if(st=="23505")sendError(res,409,"EMAIL_ALREADY_EXISTS","Email already exists");else sendError(res,500,"DATABASE_ERROR","Cannot create operator");return;}json d={{"id",PQgetvalue(r,0,0)},{"email",PQgetvalue(r,0,1)},{"fullName",PQgetvalue(r,0,2)},{"role","OPERATOR"},{"isBlocked",std::string(PQgetvalue(r,0,3))=="t"}};PQclear(r);PQfinish(c);res.status=201;res.set_content(json{{"data",d}}.dump(4),"application/json; charset=utf-8");
    });

    server.Patch(R"(/api/v1/operators/([0-9a-fA-F-]{36}))", [](const httplib::Request& req, httplib::Response& res) {
        std::string id=req.matches[1];if(!isValidUUID(id)){sendError(res,400,"VALIDATION_ERROR","Invalid operator ID");return;}
        json b;try{b=json::parse(req.body);}catch(...){sendError(res,400,"VALIDATION_ERROR","Invalid JSON");return;}
        if(!b.is_object()||b.empty()||b.size()>2){sendError(res,400,"VALIDATION_ERROR","Provide fullName and/or password");return;}
        for(auto it=b.begin();it!=b.end();++it)if(it.key()!="fullName"&&it.key()!="password"){sendError(res,400,"VALIDATION_ERROR","Unknown field");return;}
        PGconn*c=connectDatabase();if(!c){sendError(res,500,"DATABASE_ERROR","Database connection failed");return;}AuthAccount a;if(!loadAuthenticatedAccount(req,res,c,a)){PQfinish(c);return;}if(!requireRole(a,res,{"ADMIN"})){PQfinish(c);return;}
        std::string q="UPDATE hogsmeade.accounts SET ";std::vector<std::string> vals;
        if(b.contains("fullName")){if(!b["fullName"].is_string()){PQfinish(c);sendError(res,400,"VALIDATION_ERROR","fullName must be string");return;}std::string name=b["fullName"];if(name.empty()||name.size()>200||name.find_first_not_of(" \t\r\n")==std::string::npos){PQfinish(c);sendError(res,400,"VALIDATION_ERROR","Invalid fullName");return;}vals.push_back(name);q+="full_name=$"+std::to_string(vals.size());}
        if(b.contains("password")){if(!b["password"].is_string()||!validPassword(b["password"])){PQfinish(c);sendError(res,400,"VALIDATION_ERROR","Invalid password");return;}std::string hash=hashPassword(b["password"]);if(hash.empty()){PQfinish(c);sendError(res,500,"PASSWORD_ERROR","Cannot hash password");return;}if(!vals.empty())q+=", ";vals.push_back(hash);q+="password_hash=$"+std::to_string(vals.size());}
        q+=" WHERE id=$"+std::to_string(vals.size()+1)+"::uuid AND role='OPERATOR' RETURNING id::text,email,full_name,role,is_blocked";std::vector<const char*> v;for(auto&x:vals)v.push_back(x.c_str());v.push_back(id.c_str());PGresult*r=PQexecParams(c,q.c_str(),static_cast<int>(v.size()),nullptr,v.data(),nullptr,nullptr,0);
        if(PQresultStatus(r)!=PGRES_TUPLES_OK||PQntuples(r)==0){PQclear(r);PQfinish(c);sendError(res,404,"NOT_FOUND","Operator not found");return;}
        json d={{"id",PQgetvalue(r,0,0)},{"email",PQgetvalue(r,0,1)},{"fullName",PQgetvalue(r,0,2)},{"role",PQgetvalue(r,0,3)},{"isBlocked",std::string(PQgetvalue(r,0,4))=="t"}};PQclear(r);PQfinish(c);res.set_content(json{{"data",d}}.dump(4),"application/json; charset=utf-8");
    });

    auto operatorBlockHandler = [](const httplib::Request& req, httplib::Response& res, bool block) {
        std::string id=req.matches[1];if(!isValidUUID(id)){sendError(res,400,"VALIDATION_ERROR","Invalid operator ID");return;}PGconn*c=connectDatabase();if(!c){sendError(res,500,"DATABASE_ERROR","Database connection failed");return;}AuthAccount a;if(!loadAuthenticatedAccount(req,res,c,a)){PQfinish(c);return;}if(!requireRole(a,res,{"ADMIN"})){PQfinish(c);return;}const char*v[]={id.c_str(),block?"true":"false"};PGresult*r=PQexecParams(c,"UPDATE hogsmeade.accounts SET is_blocked=$2::boolean,is_logged_in=CASE WHEN $2::boolean THEN FALSE ELSE is_logged_in END WHERE id=$1::uuid AND role='OPERATOR' RETURNING id::text,is_blocked",2,nullptr,v,nullptr,nullptr,0);if(PQresultStatus(r)!=PGRES_TUPLES_OK||PQntuples(r)==0){PQclear(r);PQfinish(c);sendError(res,404,"NOT_FOUND","Operator not found");return;}json d={{"id",PQgetvalue(r,0,0)},{"isBlocked",std::string(PQgetvalue(r,0,1))=="t"}};PQclear(r);PQfinish(c);res.set_content(json{{"data",d}}.dump(4),"application/json; charset=utf-8");
    };
    server.Post(R"(/api/v1/operators/([0-9a-fA-F-]{36})/block)", [operatorBlockHandler](const httplib::Request& req, httplib::Response& res) { operatorBlockHandler(req,res,true); });
    server.Post(R"(/api/v1/operators/([0-9a-fA-F-]{36})/unblock)", [operatorBlockHandler](const httplib::Request& req, httplib::Response& res) { operatorBlockHandler(req,res,false); });


    // Обработка неизвестных маршрутов
    server.set_error_handler(
        [](const httplib::Request&, httplib::Response& res) {
            if (res.status == 404) {
                sendError(res, 404, "NOT_FOUND",
                          "Endpoint not found");
            }
        }
    );

    std::cout << "Hogsmeade server started on port 8080"
              << std::endl;

    server.listen("0.0.0.0", 8080);

    return 0;
}
