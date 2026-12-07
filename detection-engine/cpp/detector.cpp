#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <iostream>
#include <regex>
#include <string>
#include <vector>
#include "../shared/pattern_match.h"

class Finding {
public:
    std::string title;
    std::string description;
    int points;

    Finding(const std::string& t, const std::string& d, int p)
        : title(t), description(d), points(p) {}
};

class ThreatDetector {
private:
    std::vector<Finding> findings;

    void add(bool condition, const std::string& title,
             const std::string& description, int points) {
        if (condition) findings.emplace_back(title, description, points);
    }

    bool has(const std::string& text, const std::string& pattern) const {
        return contains_case_insensitive(text.c_str(), pattern.c_str()) != 0;
    }

    static std::string lower(std::string value) {
        std::transform(value.begin(), value.end(), value.begin(),
            [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        return value;
    }

    void checkUrl(const std::string& value) {
        const std::string text = lower(value);
        std::smatch match;
        const std::regex hostPattern(R"(^(?:https?://)?([^/?#]+))");
        std::string host;
        if (std::regex_search(text, match, hostPattern)) host = match[1].str();

        add(has(text, "login") || has(text, "verify") || has(text, "account") ||
            has(text, "secure") || has(text, "update") || has(text, "reward") ||
            has(text, "claim") || has(text, "bank") || has(text, "wallet") ||
            has(text, "confirm"),
            "Suspicious URL keywords",
            "The address contains words often used in deceptive sign-in or account-warning links.", 10);

        add(value.length() > 75, "Unusually long URL",
            "Long addresses can hide confusing paths or extra parameters. Length alone does not prove a threat.", 8);

        add(std::regex_search(host, std::regex(R"(^\d{1,3}(\.\d{1,3}){3}$)")),
            "IP address used as host",
            "The link uses a numeric IP address instead of a normal registered domain name.", 15);

        add(value.find('@') != std::string::npos,
            "At-sign in URL",
            "An at-sign can make a misleading address harder to read. Check which host appears after it.", 12);

        int hyphens = static_cast<int>(std::count(host.begin(), host.end(), '-'));
        add(hyphens >= 3, "Several hyphens in domain",
            "Several hyphens appear in the host name. Check the registered domain carefully.", 8);

        int dots = static_cast<int>(std::count(host.begin(), host.end(), '.'));
        add(dots >= 4, "Many domain levels",
            "The host has several dot-separated parts. Review the actual registered domain.", 10);

        add(text.rfind("http://", 0) == 0, "Connection is not encrypted",
            "This link uses HTTP rather than HTTPS. Avoid entering sensitive information on an unencrypted page.", 8);

        add(has(text, ".xyz") || has(text, ".top") || has(text, ".click") || has(text, ".work"),
            "Domain ending to review",
            "This domain ending can be legitimate, but it is worth checking carefully.", 8);

        add(has(text, "bit.ly") || has(text, "tinyurl") || has(text, "t.co") || has(text, "shorturl"),
            "URL shortener detected",
            "A shortened link hides its final destination. Check the destination before opening it.", 10);

        add(has(text, "xn--"), "Encoded domain name",
            "The host contains an internationalised domain encoding. Similar-looking characters can sometimes be used to imitate brands.", 12);
    }

    void checkMessage(const std::string& value) {
        add(has(value, "win") || has(value, "winner") || has(value, "prize") ||
            has(value, "lottery") || has(value, "reward") || has(value, "congratulations") ||
            has(value, "gift card"),
            "Prize or reward language",
            "Prize claims can be used to attract people into scams.", 18);

        add(has(value, "urgent") || has(value, "immediately") || has(value, "act now") ||
            has(value, "limited time") || has(value, "expire") || has(value, "final warning"),
            "Pressure or urgency",
            "The message tries to rush the reader and discourage careful checking.", 15);

        add(has(value, "otp") || has(value, "one time password") || has(value, "password") ||
            has(value, "pin") || has(value, "cvv") || has(value, "bank details") ||
            has(value, "card details"),
            "Sensitive information mentioned",
            "Never share passwords, PINs, CVVs or OTPs with an unverified sender.", 20);

        add(has(value, "send money") || has(value, "pay now") || has(value, "transfer") ||
            has(value, "processing fee") || has(value, "registration fee") ||
            has(value, "payment required") || has(value, "upi"),
            "Payment request language",
            "The message appears to request or encourage a payment. Verify it independently.", 18);

        add(has(value, "http://") || has(value, "https://") || has(value, "www."),
            "Link included in message",
            "The message contains a web link. Check its destination separately before opening it.", 12);

        add(has(value, "account blocked") || has(value, "account suspended") ||
            has(value, "kyc update") || has(value, "verify your account") ||
            has(value, "account will be closed"),
            "Account threat or verification claim",
            "Account-warning language can be used to steal personal information.", 17);

        add(has(value, "click here") || has(value, "claim now") ||
            has(value, "tap the link") || has(value, "download now"),
            "Strong call to action",
            "The message urges you to click, claim or download something. Confirm the sender first.", 10);

        add(has(value, "gift") && (has(value, "fee") || has(value, "pay")),
            "Gift linked to a payment",
            "A promised gift combined with a fee can be a warning sign. Verify the offer independently.", 12);
    }

    static std::string jsonEscape(const std::string& value) {
        std::string out;
        for (unsigned char c : value) {
            switch (c) {
                case '"': out += "\\\""; break;
                case '\\': out += "\\\\"; break;
                case '\n': out += "\\n"; break;
                case '\r': out += "\\r"; break;
                case '\t': out += "\\t"; break;
                default:
                    if (c < 0x20) out += ' ';
                    else out += static_cast<char>(c);
            }
        }
        return out;
    }

public:
    void analyse(const std::string& type, const std::string& content) {
        findings.clear();
        if (type == "url") checkUrl(content);
        else checkMessage(content);
    }

    void printResult() const {
        int score = 0;
        for (const auto& finding : findings) score += finding.points;
        score = std::min(score, 100);

        std::string level = score >= 60 ? "high" : score >= 30 ? "medium" : "low";
        std::string summary;
        std::string recommendation;

        if (level == "high") {
            summary = "Several warning signs were found. Do not interact with this content until you verify it independently.";
            recommendation = "Avoid opening links, replying, sending money or sharing personal information. Contact the organisation through its official website or phone number.";
        } else if (level == "medium") {
            summary = "Some warning signs were found. Check the sender or domain through an official source before proceeding.";
            recommendation = "Pause before responding. Visit the organisation's official website directly instead of using links in the content.";
        } else if (!findings.empty()) {
            summary = "A small number of warning signs were found. Stay cautious and review the details.";
            recommendation = "No strong warning pattern was detected by these checks. Still verify unexpected requests and never share confidential information.";
        } else {
            summary = "The current checks did not identify common warning patterns. This does not guarantee that the content is safe.";
            recommendation = "No strong warning pattern was detected by these checks. Still verify unexpected requests and never share confidential information.";
        }

        std::cout << "{\"score\":" << score << ",\"riskLevel\":\"" << level
                  << "\",\"summary\":\"" << jsonEscape(summary)
                  << "\",\"recommendation\":\"" << jsonEscape(recommendation)
                  << "\",\"findings\":[";
        for (size_t i = 0; i < findings.size(); ++i) {
            if (i) std::cout << ",";
            std::cout << "{\"title\":\"" << jsonEscape(findings[i].title)
                      << "\",\"description\":\"" << jsonEscape(findings[i].description)
                      << "\",\"points\":" << findings[i].points << "}";
        }
        std::cout << "]}" << std::endl;
    }
};

int main(int argc, char* argv[]) {
    if (argc < 3) {
        std::cerr << "Usage: phishlens-engine <url|message> <content>" << std::endl;
        return 1;
    }
    const std::string type = argv[1];
    const std::string content = argv[2];
    if (type != "url" && type != "message") return 1;

    ThreatDetector detector;
    detector.analyse(type, content);
    detector.printResult();
    return 0;
}
