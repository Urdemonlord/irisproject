//! Calendar endpoints: calendars and events across every mailbox
//! the user can open (own personal unlocked, plus shared grants).
//! Events live on the mail server (JMAP calendars, see
//! `iris_mail::calendar`); this module owns access, validation,
//! invite mail, and audit.
//!
//! Access is the same chokepoint as mail: `owned_mailbox` per
//! handler, nonmember 404. Credentials follow the mailbox kind: a
//! shared calendar is opened with the member's own login (the
//! group has no credential), a personal one with that mailbox's
//! session credential (locked linked mailbox -> 403
//! `mailbox_locked`).
use crate::email_address::valid_compose_address;
use crate::{
    check_read_limit, mailbox_creds, owned_mailbox, ApiError, ApiResult, AppState, Creds,
    CurrentUser, OwnedMailbox, S,
};
use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    response::IntoResponse,
    Extension, Json,
};
use iris_config::limits::SENDS_PER_HOUR;
use iris_mail::calendar::{
    format_local, parse_local, recurrence_rule_supported, validate_recurrence_rule,
    MAX_EVENT_DURATION_DAYS,
};
use iris_mail::{CalendarEventInput, Compose, Recurrence};
use serde::Deserialize;
use serde_json::{json, Value};

const MAX_TITLE_CHARS: usize = 200;
const MAX_TIMEZONE_CHARS: usize = 64;
const MAX_ATTENDEES: usize = 50;
const MAX_REMINDER_MINUTES: i64 = 40_320; // four weeks
const MAX_LOCATION_CHARS: usize = 500;
const MAX_DESCRIPTION_CHARS: usize = 10_000;

/// IANA zones the contract accepts: every zone and link name
/// in tzdata 2026e (the `Z` and `L` lines of `tzdata.zi`),
/// unioned with the legacy names browsers and older clients
/// still offer (`Intl.supportedValuesOf('timeZone')`, where
/// the web timezone picker gets its values, e.g.
/// Asia/Ho_Chi_Minh, Asia/Kathmandu, Asia/Yangon,
/// America/Argentina/Buenos_Aires, Atlantic/Faroe, and the
/// older Atlantic/Faeroe, Asia/Saigon, Asia/Rangoon spellings).
/// Modern and legacy aliases are both accepted so a stored
/// event never becomes uneditable over a rename. No chrono-tz
/// dependency in the workspace, so this allowlist is the
/// validation: an arbitrary string must never reach the mail
/// server as a timeZone (it would store or reject it
/// unpredictably, and a later edit would write it back).
/// Sorted for binary search; regenerate from tzdata.zi plus
/// the Intl list when either grows.
const KNOWN_TIMEZONES: &[&str] = &[
    "Africa/Abidjan",
    "Africa/Accra",
    "Africa/Addis_Ababa",
    "Africa/Algiers",
    "Africa/Asmara",
    "Africa/Asmera",
    "Africa/Bamako",
    "Africa/Bangui",
    "Africa/Banjul",
    "Africa/Bissau",
    "Africa/Blantyre",
    "Africa/Brazzaville",
    "Africa/Bujumbura",
    "Africa/Cairo",
    "Africa/Casablanca",
    "Africa/Ceuta",
    "Africa/Conakry",
    "Africa/Dakar",
    "Africa/Dar_es_Salaam",
    "Africa/Djibouti",
    "Africa/Douala",
    "Africa/El_Aaiun",
    "Africa/Freetown",
    "Africa/Gaborone",
    "Africa/Harare",
    "Africa/Johannesburg",
    "Africa/Juba",
    "Africa/Kampala",
    "Africa/Khartoum",
    "Africa/Kigali",
    "Africa/Kinshasa",
    "Africa/Lagos",
    "Africa/Libreville",
    "Africa/Lome",
    "Africa/Luanda",
    "Africa/Lubumbashi",
    "Africa/Lusaka",
    "Africa/Malabo",
    "Africa/Maputo",
    "Africa/Maseru",
    "Africa/Mbabane",
    "Africa/Mogadishu",
    "Africa/Monrovia",
    "Africa/Nairobi",
    "Africa/Ndjamena",
    "Africa/Niamey",
    "Africa/Nouakchott",
    "Africa/Ouagadougou",
    "Africa/Porto-Novo",
    "Africa/Sao_Tome",
    "Africa/Timbuktu",
    "Africa/Tripoli",
    "Africa/Tunis",
    "Africa/Windhoek",
    "America/Adak",
    "America/Anchorage",
    "America/Anguilla",
    "America/Antigua",
    "America/Araguaina",
    "America/Argentina/Buenos_Aires",
    "America/Argentina/Catamarca",
    "America/Argentina/ComodRivadavia",
    "America/Argentina/Cordoba",
    "America/Argentina/Jujuy",
    "America/Argentina/La_Rioja",
    "America/Argentina/Mendoza",
    "America/Argentina/Rio_Gallegos",
    "America/Argentina/Salta",
    "America/Argentina/San_Juan",
    "America/Argentina/San_Luis",
    "America/Argentina/Tucuman",
    "America/Argentina/Ushuaia",
    "America/Aruba",
    "America/Asuncion",
    "America/Atikokan",
    "America/Atka",
    "America/Bahia",
    "America/Bahia_Banderas",
    "America/Barbados",
    "America/Belem",
    "America/Belize",
    "America/Blanc-Sablon",
    "America/Boa_Vista",
    "America/Bogota",
    "America/Boise",
    "America/Buenos_Aires",
    "America/Cambridge_Bay",
    "America/Campo_Grande",
    "America/Cancun",
    "America/Caracas",
    "America/Catamarca",
    "America/Cayenne",
    "America/Cayman",
    "America/Chicago",
    "America/Chihuahua",
    "America/Ciudad_Juarez",
    "America/Coral_Harbour",
    "America/Cordoba",
    "America/Costa_Rica",
    "America/Coyhaique",
    "America/Creston",
    "America/Cuiaba",
    "America/Curacao",
    "America/Danmarkshavn",
    "America/Dawson",
    "America/Dawson_Creek",
    "America/Denver",
    "America/Detroit",
    "America/Dominica",
    "America/Edmonton",
    "America/Eirunepe",
    "America/El_Salvador",
    "America/Ensenada",
    "America/Fort_Nelson",
    "America/Fort_Wayne",
    "America/Fortaleza",
    "America/Glace_Bay",
    "America/Godthab",
    "America/Goose_Bay",
    "America/Grand_Turk",
    "America/Grenada",
    "America/Guadeloupe",
    "America/Guatemala",
    "America/Guayaquil",
    "America/Guyana",
    "America/Halifax",
    "America/Havana",
    "America/Hermosillo",
    "America/Indiana/Indianapolis",
    "America/Indiana/Knox",
    "America/Indiana/Marengo",
    "America/Indiana/Petersburg",
    "America/Indiana/Tell_City",
    "America/Indiana/Vevay",
    "America/Indiana/Vincennes",
    "America/Indiana/Winamac",
    "America/Indianapolis",
    "America/Inuvik",
    "America/Iqaluit",
    "America/Jamaica",
    "America/Jujuy",
    "America/Juneau",
    "America/Kentucky/Louisville",
    "America/Kentucky/Monticello",
    "America/Knox_IN",
    "America/Kralendijk",
    "America/La_Paz",
    "America/Lima",
    "America/Los_Angeles",
    "America/Louisville",
    "America/Lower_Princes",
    "America/Maceio",
    "America/Managua",
    "America/Manaus",
    "America/Marigot",
    "America/Martinique",
    "America/Matamoros",
    "America/Mazatlan",
    "America/Mendoza",
    "America/Menominee",
    "America/Merida",
    "America/Metlakatla",
    "America/Mexico_City",
    "America/Miquelon",
    "America/Moncton",
    "America/Monterrey",
    "America/Montevideo",
    "America/Montreal",
    "America/Montserrat",
    "America/Nassau",
    "America/New_York",
    "America/Nipigon",
    "America/Nome",
    "America/Noronha",
    "America/North_Dakota/Beulah",
    "America/North_Dakota/Center",
    "America/North_Dakota/New_Salem",
    "America/Nuuk",
    "America/Ojinaga",
    "America/Panama",
    "America/Pangnirtung",
    "America/Paramaribo",
    "America/Phoenix",
    "America/Port-au-Prince",
    "America/Port_of_Spain",
    "America/Porto_Acre",
    "America/Porto_Velho",
    "America/Puerto_Rico",
    "America/Punta_Arenas",
    "America/Rainy_River",
    "America/Rankin_Inlet",
    "America/Recife",
    "America/Regina",
    "America/Resolute",
    "America/Rio_Branco",
    "America/Rosario",
    "America/Santa_Isabel",
    "America/Santarem",
    "America/Santiago",
    "America/Santo_Domingo",
    "America/Sao_Paulo",
    "America/Scoresbysund",
    "America/Shiprock",
    "America/Sitka",
    "America/St_Barthelemy",
    "America/St_Johns",
    "America/St_Kitts",
    "America/St_Lucia",
    "America/St_Thomas",
    "America/St_Vincent",
    "America/Swift_Current",
    "America/Tegucigalpa",
    "America/Thule",
    "America/Thunder_Bay",
    "America/Tijuana",
    "America/Toronto",
    "America/Tortola",
    "America/Vancouver",
    "America/Virgin",
    "America/Whitehorse",
    "America/Winnipeg",
    "America/Yakutat",
    "America/Yellowknife",
    "Antarctica/Casey",
    "Antarctica/Davis",
    "Antarctica/DumontDUrville",
    "Antarctica/Macquarie",
    "Antarctica/Mawson",
    "Antarctica/McMurdo",
    "Antarctica/Palmer",
    "Antarctica/Rothera",
    "Antarctica/South_Pole",
    "Antarctica/Syowa",
    "Antarctica/Troll",
    "Antarctica/Vostok",
    "Arctic/Longyearbyen",
    "Asia/Aden",
    "Asia/Almaty",
    "Asia/Amman",
    "Asia/Anadyr",
    "Asia/Aqtau",
    "Asia/Aqtobe",
    "Asia/Ashgabat",
    "Asia/Ashkhabad",
    "Asia/Atyrau",
    "Asia/Baghdad",
    "Asia/Bahrain",
    "Asia/Baku",
    "Asia/Bangkok",
    "Asia/Barnaul",
    "Asia/Beirut",
    "Asia/Bishkek",
    "Asia/Brunei",
    "Asia/Calcutta",
    "Asia/Chita",
    "Asia/Choibalsan",
    "Asia/Chongqing",
    "Asia/Chungking",
    "Asia/Colombo",
    "Asia/Dacca",
    "Asia/Damascus",
    "Asia/Dhaka",
    "Asia/Dili",
    "Asia/Dubai",
    "Asia/Dushanbe",
    "Asia/Famagusta",
    "Asia/Gaza",
    "Asia/Harbin",
    "Asia/Hebron",
    "Asia/Ho_Chi_Minh",
    "Asia/Hong_Kong",
    "Asia/Hovd",
    "Asia/Irkutsk",
    "Asia/Istanbul",
    "Asia/Jakarta",
    "Asia/Jayapura",
    "Asia/Jerusalem",
    "Asia/Kabul",
    "Asia/Kamchatka",
    "Asia/Karachi",
    "Asia/Kashgar",
    "Asia/Kathmandu",
    "Asia/Katmandu",
    "Asia/Khandyga",
    "Asia/Kolkata",
    "Asia/Krasnoyarsk",
    "Asia/Kuala_Lumpur",
    "Asia/Kuching",
    "Asia/Kuwait",
    "Asia/Macao",
    "Asia/Macau",
    "Asia/Magadan",
    "Asia/Makassar",
    "Asia/Manila",
    "Asia/Muscat",
    "Asia/Nicosia",
    "Asia/Novokuznetsk",
    "Asia/Novosibirsk",
    "Asia/Omsk",
    "Asia/Oral",
    "Asia/Phnom_Penh",
    "Asia/Pontianak",
    "Asia/Pyongyang",
    "Asia/Qatar",
    "Asia/Qostanay",
    "Asia/Qyzylorda",
    "Asia/Rangoon",
    "Asia/Riyadh",
    "Asia/Saigon",
    "Asia/Sakhalin",
    "Asia/Samarkand",
    "Asia/Seoul",
    "Asia/Shanghai",
    "Asia/Singapore",
    "Asia/Srednekolymsk",
    "Asia/Taipei",
    "Asia/Tashkent",
    "Asia/Tbilisi",
    "Asia/Tehran",
    "Asia/Tel_Aviv",
    "Asia/Thimbu",
    "Asia/Thimphu",
    "Asia/Tokyo",
    "Asia/Tomsk",
    "Asia/Ujung_Pandang",
    "Asia/Ulaanbaatar",
    "Asia/Ulan_Bator",
    "Asia/Urumqi",
    "Asia/Ust-Nera",
    "Asia/Vientiane",
    "Asia/Vladivostok",
    "Asia/Yakutsk",
    "Asia/Yangon",
    "Asia/Yekaterinburg",
    "Asia/Yerevan",
    "Atlantic/Azores",
    "Atlantic/Bermuda",
    "Atlantic/Canary",
    "Atlantic/Cape_Verde",
    "Atlantic/Faeroe",
    "Atlantic/Faroe",
    "Atlantic/Jan_Mayen",
    "Atlantic/Madeira",
    "Atlantic/Reykjavik",
    "Atlantic/South_Georgia",
    "Atlantic/St_Helena",
    "Atlantic/Stanley",
    "Australia/ACT",
    "Australia/Adelaide",
    "Australia/Brisbane",
    "Australia/Broken_Hill",
    "Australia/Canberra",
    "Australia/Currie",
    "Australia/Darwin",
    "Australia/Eucla",
    "Australia/Hobart",
    "Australia/LHI",
    "Australia/Lindeman",
    "Australia/Lord_Howe",
    "Australia/Melbourne",
    "Australia/NSW",
    "Australia/North",
    "Australia/Perth",
    "Australia/Queensland",
    "Australia/South",
    "Australia/Sydney",
    "Australia/Tasmania",
    "Australia/Victoria",
    "Australia/West",
    "Australia/Yancowinna",
    "Brazil/Acre",
    "Brazil/DeNoronha",
    "Brazil/East",
    "Brazil/West",
    "CET",
    "CST6CDT",
    "Canada/Atlantic",
    "Canada/Central",
    "Canada/Eastern",
    "Canada/Mountain",
    "Canada/Newfoundland",
    "Canada/Pacific",
    "Canada/Saskatchewan",
    "Canada/Yukon",
    "Chile/Continental",
    "Chile/EasterIsland",
    "Cuba",
    "EET",
    "EST",
    "EST5EDT",
    "Egypt",
    "Eire",
    "Etc/GMT",
    "Etc/GMT+0",
    "Etc/GMT+1",
    "Etc/GMT+10",
    "Etc/GMT+11",
    "Etc/GMT+12",
    "Etc/GMT+2",
    "Etc/GMT+3",
    "Etc/GMT+4",
    "Etc/GMT+5",
    "Etc/GMT+6",
    "Etc/GMT+7",
    "Etc/GMT+8",
    "Etc/GMT+9",
    "Etc/GMT-0",
    "Etc/GMT-1",
    "Etc/GMT-10",
    "Etc/GMT-11",
    "Etc/GMT-12",
    "Etc/GMT-13",
    "Etc/GMT-14",
    "Etc/GMT-2",
    "Etc/GMT-3",
    "Etc/GMT-4",
    "Etc/GMT-5",
    "Etc/GMT-6",
    "Etc/GMT-7",
    "Etc/GMT-8",
    "Etc/GMT-9",
    "Etc/GMT0",
    "Etc/Greenwich",
    "Etc/UCT",
    "Etc/UTC",
    "Etc/Universal",
    "Etc/Zulu",
    "Europe/Amsterdam",
    "Europe/Andorra",
    "Europe/Astrakhan",
    "Europe/Athens",
    "Europe/Belfast",
    "Europe/Belgrade",
    "Europe/Berlin",
    "Europe/Bratislava",
    "Europe/Brussels",
    "Europe/Bucharest",
    "Europe/Budapest",
    "Europe/Busingen",
    "Europe/Chisinau",
    "Europe/Copenhagen",
    "Europe/Dublin",
    "Europe/Gibraltar",
    "Europe/Guernsey",
    "Europe/Helsinki",
    "Europe/Isle_of_Man",
    "Europe/Istanbul",
    "Europe/Jersey",
    "Europe/Kaliningrad",
    "Europe/Kiev",
    "Europe/Kirov",
    "Europe/Kyiv",
    "Europe/Lisbon",
    "Europe/Ljubljana",
    "Europe/London",
    "Europe/Luxembourg",
    "Europe/Madrid",
    "Europe/Malta",
    "Europe/Mariehamn",
    "Europe/Minsk",
    "Europe/Monaco",
    "Europe/Moscow",
    "Europe/Nicosia",
    "Europe/Oslo",
    "Europe/Paris",
    "Europe/Podgorica",
    "Europe/Prague",
    "Europe/Riga",
    "Europe/Rome",
    "Europe/Samara",
    "Europe/San_Marino",
    "Europe/Sarajevo",
    "Europe/Saratov",
    "Europe/Simferopol",
    "Europe/Skopje",
    "Europe/Sofia",
    "Europe/Stockholm",
    "Europe/Tallinn",
    "Europe/Tirane",
    "Europe/Tiraspol",
    "Europe/Ulyanovsk",
    "Europe/Uzhgorod",
    "Europe/Vaduz",
    "Europe/Vatican",
    "Europe/Vienna",
    "Europe/Vilnius",
    "Europe/Volgograd",
    "Europe/Warsaw",
    "Europe/Zagreb",
    "Europe/Zaporozhye",
    "Europe/Zurich",
    "GB",
    "GB-Eire",
    "GMT",
    "GMT+0",
    "GMT-0",
    "GMT0",
    "Greenwich",
    "HST",
    "Hongkong",
    "Iceland",
    "Indian/Antananarivo",
    "Indian/Chagos",
    "Indian/Christmas",
    "Indian/Cocos",
    "Indian/Comoro",
    "Indian/Kerguelen",
    "Indian/Mahe",
    "Indian/Maldives",
    "Indian/Mauritius",
    "Indian/Mayotte",
    "Indian/Reunion",
    "Iran",
    "Israel",
    "Jamaica",
    "Japan",
    "Kwajalein",
    "Libya",
    "MET",
    "MST",
    "MST7MDT",
    "Mexico/BajaNorte",
    "Mexico/BajaSur",
    "Mexico/General",
    "NZ",
    "NZ-CHAT",
    "Navajo",
    "PRC",
    "PST8PDT",
    "Pacific/Apia",
    "Pacific/Auckland",
    "Pacific/Bougainville",
    "Pacific/Chatham",
    "Pacific/Chuuk",
    "Pacific/Easter",
    "Pacific/Efate",
    "Pacific/Enderbury",
    "Pacific/Fakaofo",
    "Pacific/Fiji",
    "Pacific/Funafuti",
    "Pacific/Galapagos",
    "Pacific/Gambier",
    "Pacific/Guadalcanal",
    "Pacific/Guam",
    "Pacific/Honolulu",
    "Pacific/Johnston",
    "Pacific/Kanton",
    "Pacific/Kiritimati",
    "Pacific/Kosrae",
    "Pacific/Kwajalein",
    "Pacific/Majuro",
    "Pacific/Marquesas",
    "Pacific/Midway",
    "Pacific/Nauru",
    "Pacific/Niue",
    "Pacific/Norfolk",
    "Pacific/Noumea",
    "Pacific/Pago_Pago",
    "Pacific/Palau",
    "Pacific/Pitcairn",
    "Pacific/Pohnpei",
    "Pacific/Ponape",
    "Pacific/Port_Moresby",
    "Pacific/Rarotonga",
    "Pacific/Saipan",
    "Pacific/Samoa",
    "Pacific/Tahiti",
    "Pacific/Tarawa",
    "Pacific/Tongatapu",
    "Pacific/Truk",
    "Pacific/Wake",
    "Pacific/Wallis",
    "Pacific/Yap",
    "Poland",
    "Portugal",
    "ROC",
    "ROK",
    "Singapore",
    "Turkey",
    "UCT",
    "US/Alaska",
    "US/Aleutian",
    "US/Arizona",
    "US/Central",
    "US/East-Indiana",
    "US/Eastern",
    "US/Hawaii",
    "US/Indiana-Starke",
    "US/Michigan",
    "US/Mountain",
    "US/Pacific",
    "US/Samoa",
    "UTC",
    "Universal",
    "W-SU",
    "WET",
    "Zulu",
];

fn valid_timezone(tz: &str) -> bool {
    KNOWN_TIMEZONES.binary_search(&tz).is_ok()
}

/// DST wall-time check for the major regimes, the server-side
/// mirror of the web check (which uses the browser tz
/// database and covers every zone). There is no tz database
/// dependency here, so this covers the US/Canada, EU, UK,
/// south-east Australia, and New Zealand rules; other DST
/// zones rely on the web check. EU transitions happen at
/// 01:00 UTC, so the local gap/overlap hour depends on the
/// zone's standard offset: Azores (-01) 00:00, Lisbon/Faroe/
/// Canary/Madeira (00) 01:00, central Europe (+01) 02:00,
/// Athens/Nicosia/eastern Europe (+02) 03:00. One uniform
/// 02:00 window both accepted nonexistent times and rejected
/// valid ones outside central Europe. Returns the transition kind
/// when `dt` falls in a spring-forward gap or a fall-back
/// repeated hour. Both are rejected by validation: the
/// contract carries wall time plus zone and cannot encode
/// which ambiguous instant was meant, so neither is left to a
/// server default.
fn dst_transition(tz: &str, dt: chrono::NaiveDateTime) -> Option<&'static str> {
    use chrono::{Datelike, Timelike};
    fn nth_sunday(year: i32, month: u32, n: u32) -> u32 {
        let first = chrono::NaiveDate::from_ymd_opt(year, month, 1).unwrap();
        let offset = (7 - first.weekday().num_days_from_sunday()) % 7;
        1 + offset + 7 * (n - 1)
    }
    fn last_sunday(year: i32, month: u32) -> u32 {
        let next = if month == 12 {
            chrono::NaiveDate::from_ymd_opt(year + 1, 1, 1).unwrap()
        } else {
            chrono::NaiveDate::from_ymd_opt(year, month + 1, 1).unwrap()
        };
        let last = next.pred_opt().unwrap();
        last.day() - last.weekday().num_days_from_sunday()
    }
    // (spring month, spring day, gap start min, gap end min,
    //  fall month, fall day, overlap start min, overlap end min)
    let (year, month, day) = (dt.year(), dt.month(), dt.day());
    let minutes = dt.hour() * 60 + dt.minute();
    let us_canada = tz.starts_with("America/Indiana/")
        || tz.starts_with("America/Kentucky/")
        || tz.starts_with("America/North_Dakota/")
        || matches!(
            tz,
            "America/Adak"
                | "America/Anchorage"
                | "America/Atka"
                | "America/Boise"
                | "America/Cambridge_Bay"
                | "America/Chicago"
                | "America/Ciudad_Juarez"
                | "America/Denver"
                | "America/Detroit"
                | "America/Edmonton"
                | "America/Ensenada"
                | "America/Glace_Bay"
                | "America/Goose_Bay"
                | "America/Grand_Turk"
                | "America/Halifax"
                | "America/Inuvik"
                | "America/Iqaluit"
                | "America/Juneau"
                | "America/Los_Angeles"
                | "America/Matamoros"
                | "America/Menominee"
                | "America/Metlakatla"
                | "America/Moncton"
                | "America/Montreal"
                | "America/Nassau"
                | "America/New_York"
                | "America/Nipigon"
                | "America/Nome"
                | "America/Ojinaga"
                | "America/Pangnirtung"
                | "America/Port-au-Prince"
                | "America/Rainy_River"
                | "America/Rankin_Inlet"
                | "America/Resolute"
                | "America/Santa_Isabel"
                | "America/Shiprock"
                | "America/Sitka"
                | "America/St_Johns"
                | "America/Thunder_Bay"
                | "America/Tijuana"
                | "America/Toronto"
                | "America/Vancouver"
                | "America/Winnipeg"
                | "America/Yakutat"
                | "America/Yellowknife"
                | "Atlantic/Bermuda"
                // Legacy/modern spellings of the same zones.
                | "America/Indianapolis"
                | "America/Louisville"
                | "America/Fort_Wayne"
                | "America/Knox_IN"
                | "Canada/Atlantic"
                | "Canada/Central"
                | "Canada/Eastern"
                | "Canada/Mountain"
                | "Canada/Newfoundland"
                | "Canada/Pacific"
                | "Mexico/BajaNorte"
                | "US/Alaska"
                | "US/Aleutian"
                | "US/Central"
                | "US/East-Indiana"
                | "US/Eastern"
                | "US/Indiana-Starke"
                | "US/Michigan"
                | "US/Mountain"
                | "US/Pacific"
        );
    let uk = matches!(
        tz,
        "Europe/London"
            | "Europe/Dublin"
            | "Europe/Jersey"
            | "Europe/Guernsey"
            | "Europe/Isle_of_Man"
            | "Europe/Belfast"
            | "GB"
            | "GB-Eire"
            | "Eire"
    );
    // EU groups by standard offset (see above): the local
    // transition hour is 01:00 UTC plus the standard offset.
    let eu_west = matches!(
        tz,
        "Europe/Lisbon"
            | "Atlantic/Madeira"
            | "Atlantic/Canary"
            | "Atlantic/Faroe"
            | "Atlantic/Faeroe"
            | "Portugal"
            | "WET"
    );
    let eu_east = matches!(
        tz,
        "Europe/Athens"
            | "Europe/Bucharest"
            | "Europe/Chisinau"
            | "Europe/Helsinki"
            | "Europe/Kyiv"
            | "Europe/Kiev"
            | "Europe/Mariehamn"
            | "Europe/Nicosia"
            | "Europe/Riga"
            | "Europe/Sofia"
            | "Europe/Tallinn"
            | "Europe/Tiraspol"
            | "Europe/Uzhgorod"
            | "Europe/Vilnius"
            | "Europe/Zaporozhye"
            | "Asia/Nicosia"
            | "EET"
    );
    let eu_central = !uk
        && !eu_west
        && !eu_east
        && ((tz.starts_with("Europe/")
            && !matches!(
                tz,
                // No-DST Europe: Russia, Turkey, Belarus,
                // Iceland, and Simferopol (Moscow time).
                "Europe/Moscow"
                    | "Europe/Istanbul"
                    | "Europe/Minsk"
                    | "Europe/Reykjavik"
                    | "Europe/Kaliningrad"
                    | "Europe/Volgograd"
                    | "Europe/Samara"
                    | "Europe/Saratov"
                    | "Europe/Ulyanovsk"
                    | "Europe/Astrakhan"
                    | "Europe/Kirov"
                    | "Europe/Simferopol"
            ))
            || matches!(
                tz,
                "Africa/Ceuta" | "Atlantic/Jan_Mayen" | "CET" | "MET" | "Poland"
            ));
    let eu = eu_west || eu_east || eu_central || tz == "Atlantic/Azores";
    let au = matches!(
        tz,
        "Australia/Sydney"
            | "Australia/Melbourne"
            | "Australia/Canberra"
            | "Australia/Hobart"
            | "Australia/Adelaide"
            | "Australia/Currie"
            | "Australia/ACT"
            | "Australia/NSW"
            | "Australia/Victoria"
            | "Australia/Tasmania"
            | "Australia/South"
            | "Australia/Yancowinna"
    );
    let nz = matches!(
        tz,
        "Pacific/Auckland" | "Antarctica/McMurdo" | "Antarctica/South_Pole" | "NZ"
    );
    // (month, day, start minute, end minute) per transition.
    type Transition = (u32, u32, u32, u32);
    let (spring, fall): (Transition, Transition) = if us_canada {
        (
            (3, nth_sunday(year, 3, 2), 120, 180),
            (11, nth_sunday(year, 11, 1), 60, 120),
        )
    } else if eu {
        // Same last-Sunday dates for every EU group; only the
        // local hour moves with the standard offset. Spring
        // gap and fall overlap share that hour.
        let start = if tz == "Atlantic/Azores" {
            0
        } else if eu_west {
            60
        } else if eu_east {
            180
        } else {
            120
        };
        (
            (3, last_sunday(year, 3), start, start + 60),
            (10, last_sunday(year, 10), start, start + 60),
        )
    } else if uk {
        (
            (3, last_sunday(year, 3), 60, 120),
            (10, last_sunday(year, 10), 60, 120),
        )
    } else if au {
        (
            (10, nth_sunday(year, 10, 1), 120, 180),
            (4, nth_sunday(year, 4, 1), 120, 180),
        )
    } else if matches!(tz, "Australia/Lord_Howe" | "Australia/LHI") {
        (
            (10, nth_sunday(year, 10, 1), 120, 150),
            (4, nth_sunday(year, 4, 1), 90, 120),
        )
    } else if nz {
        (
            (9, last_sunday(year, 9), 120, 180),
            (4, nth_sunday(year, 4, 1), 120, 180),
        )
    } else if matches!(tz, "Pacific/Chatham" | "NZ-CHAT") {
        (
            (9, last_sunday(year, 9), 165, 225),
            (4, nth_sunday(year, 4, 1), 165, 225),
        )
    } else {
        return None;
    };
    if month == spring.0 && day == spring.1 && (spring.2..spring.3).contains(&minutes) {
        return Some("gap");
    }
    if month == fall.0 && day == fall.1 && (fall.2..fall.3).contains(&minutes) {
        return Some("ambiguous");
    }
    None
}

/// Strip CR/LF (and other controls) from a mail subject line:
/// an event title must never inject headers.
fn clean_subject(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

fn invalid() -> ApiError {
    ApiError(StatusCode::BAD_REQUEST, "invalid_event")
}

/// Resolve one mailbox for a calendar handler: access check plus
/// the credential that opens its calendars. `write` handlers
/// (create, update, delete event) require editor or owner on a
/// shared mailbox; a viewer reads events only (bug-hunt L3).
async fn resolve(
    s: &AppState,
    u: &CurrentUser,
    mailbox_id: &str,
    write: bool,
) -> Result<(OwnedMailbox, Creds), ApiError> {
    let mb = owned_mailbox(s, u, mailbox_id).await?;
    if write {
        mb.require_write()?;
    }
    let creds = if mb.is_shared() {
        u.creds.clone()
    } else {
        mailbox_creds(u, mailbox_id)?.clone()
    };
    Ok((mb, creds))
}

/// GET /api/v1/calendars — every calendar in every accessible
/// mailbox. A mailbox whose calendar fetch fails (or a locked
/// linked mailbox) is skipped and logged; the rest still list.
pub(crate) async fn list_calendars(State(s): S, Extension(u): Extension<CurrentUser>) -> ApiResult {
    check_read_limit(&s, &u).await?;
    let rows: Vec<(String, String, String, String)> = sqlx::query_as(
        "SELECT id,email_address,kind,mail_server_account_id FROM permanent_mailboxes \
         WHERE status='active' \
           AND (user_id=? \
                OR (kind='shared' AND EXISTS (SELECT 1 FROM mailbox_access ma \
                                              WHERE ma.mailbox_id=permanent_mailboxes.id \
                                                AND ma.user_id=?))) \
         ORDER BY created_at",
    )
    .bind(&u.user_id)
    .bind(&u.user_id)
    .fetch_all(&s.pool)
    .await?;
    let mut calendars = Vec::new();
    let mut attempted = 0usize;
    let mut failed = 0usize;
    for (mailbox_id, email, kind, account_id) in rows {
        let creds = if kind == "shared" {
            Some(u.creds.clone())
        } else {
            u.creds_for(&mailbox_id).cloned()
        };
        let Some(creds) = creds else {
            // Linked but not unlocked in this session: no calendar
            // to show until the user unlocks the mailbox.
            continue;
        };
        attempted += 1;
        match s
            .jmap
            .list_calendars(&creds.user, &creds.pass, &account_id)
            .await
        {
            Ok(list) => {
                for cal in list {
                    calendars.push(json!({
                        "mailbox_id": mailbox_id,
                        "email": email,
                        "kind": kind,
                        "calendar_id": cal.id,
                        "name": cal.name,
                        "is_default": cal.is_default,
                    }));
                }
            }
            Err(e) => {
                failed += 1;
                tracing::warn!("calendars for mailbox {mailbox_id} skipped: {e}");
            }
        }
    }
    // Partial failure still lists what loaded; total failure is
    // a mail-server error, not an empty calendar list the user
    // would read as "my calendars are gone".
    if attempted > 0 && failed == attempted {
        return Err(ApiError(StatusCode::BAD_GATEWAY, "mail_server_error"));
    }
    Ok(Json(json!({
        "calendars": calendars,
        // Partial failure is marked, never presented as a
        // complete list.
        "partial": failed > 0,
        "failed_mailboxes": failed,
    }))
    .into_response())
}

#[derive(Deserialize)]
pub(crate) struct EventsQuery {
    pub(crate) after: Option<String>,
    pub(crate) before: Option<String>,
}

/// Widest event window one request may expand recurrences
/// over. A year plus slack covers a month view with margin;
/// unbounded expansion is refused outright.
const MAX_WINDOW_DAYS: i64 = 370;

/// GET .../events?after=&before= — window bounds as naive
/// UTC ISO strings (the web converts its local month bounds
/// to UTC). Both bounds are required (recurrence expansion
/// over an unbounded window is a server-side DoS), the
/// window is capped, and the mail layer is always given the
/// explicit UTC zone so the window never shifts with the
/// mail server's default timezone. The response marks
/// partial listings (skipped unreadable events) instead of
/// presenting them as complete.
pub(crate) async fn list_events(
    State(s): S,
    Extension(u): Extension<CurrentUser>,
    Path((mailbox_id, calendar_id)): Path<(String, String)>,
    Query(q): Query<EventsQuery>,
) -> ApiResult {
    let (mb, creds) = resolve(&s, &u, &mailbox_id, false).await?;
    let (Some(after_raw), Some(before_raw)) = (&q.after, &q.before) else {
        return Err(invalid());
    };
    let after = parse_local(after_raw).ok_or_else(invalid)?;
    let before = parse_local(before_raw).ok_or_else(invalid)?;
    if before <= after || before - after > chrono::Duration::days(MAX_WINDOW_DAYS) {
        return Err(invalid());
    }
    check_read_limit(&s, &u).await?;
    let page = s
        .jmap
        .list_events_detailed(
            &creds.user,
            &creds.pass,
            &mb.account_id,
            &calendar_id,
            Some(&format_local(after)),
            Some(&format_local(before)),
            Some("UTC"),
        )
        .await
        .map_err(|e| {
            // Server error type and description only, never
            // credentials: a bare 502 here once hid an
            // unsupportedFilter for a whole deploy cycle.
            tracing::warn!("calendar events list failed: {e}");
            match e {
                iris_mail::MailError::Protocol(msg) if msg.starts_with("calendar_truncated") => {
                    ApiError(StatusCode::BAD_GATEWAY, "calendar_truncated")
                }
                other => ApiError::from(other),
            }
        })?;
    Ok(Json(json!({
        "events": page.events,
        "partial": page.skipped > 0,
        "skipped": page.skipped,
    }))
    .into_response())
}

/// Event fields as the web sends them. Every field defaults so a
/// missing or empty one lands in `validate` and answers 400
/// `invalid_event`, not an extractor rejection.
#[derive(Deserialize, Default)]
pub(crate) struct EventBody {
    #[serde(default)]
    title: String,
    #[serde(default)]
    start: String,
    #[serde(default)]
    end: String,
    #[serde(default)]
    all_day: bool,
    #[serde(default)]
    timezone: String,
    #[serde(default)]
    location: Option<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    attendees: Vec<String>,
    #[serde(default = "default_recurrence")]
    recurrence: String,
    /// Opaque stored rule carried back on edit (see mail
    /// crate). Absent means the enum above is authoritative,
    /// and an edit of an event whose stored rule the enum
    /// cannot express is refused instead of destroying it.
    #[serde(default)]
    recurrence_rule: Option<Value>,
    /// True when the user deliberately changed the repeat
    /// option on edit; only then may a foreign stored rule be
    /// replaced by the enum instead of carried back.
    #[serde(default)]
    recurrence_changed: bool,
    #[serde(default)]
    reminder_minutes: Option<i64>,
}

fn default_recurrence() -> String {
    "none".to_string()
}

/// Contract validation. Returns the typed input the mail crate
/// encodes; any failure is the one `invalid_event` error.
fn validate(b: EventBody) -> Result<CalendarEventInput, ApiError> {
    let title = b.title.trim().to_string();
    if title.is_empty()
        || title.chars().count() > MAX_TITLE_CHARS
        || title.chars().any(char::is_control)
    {
        return Err(invalid());
    }
    let start = parse_local(&b.start).ok_or_else(invalid)?;
    let end = parse_local(&b.end).ok_or_else(invalid)?;
    // All-day events are dates: force midnight so a time-of-day
    // cannot shift the day the event blocks.
    let (start, end) = if b.all_day {
        let midnight = |t: chrono::NaiveDateTime| t.date().and_hms_opt(0, 0, 0).ok_or_else(invalid);
        (midnight(start)?, midnight(end)?)
    } else {
        (start, end)
    };
    // Timed events need a positive length. An all-day event
    // may end on its start date; that normalizes to the
    // exclusive end start + 1 day, never a stored P0D.
    if end < start || (!b.all_day && end == start) {
        return Err(invalid());
    }
    let end = if b.all_day && end == start {
        end + chrono::Duration::days(1)
    } else {
        end
    };
    // Bound duration at write to the read cap: a longer event
    // would be skipped on read and could never be edited.
    if end - start > chrono::Duration::days(MAX_EVENT_DURATION_DAYS) {
        return Err(invalid());
    }
    let timezone = b.timezone.trim().to_string();
    if timezone.chars().count() > MAX_TIMEZONE_CHARS || !valid_timezone(&timezone) {
        return Err(invalid());
    }
    // Nonexistent and ambiguous wall times are rejected (see
    // dst_transition); all-day dates are exempt.
    if !b.all_day
        && (dst_transition(&timezone, start).is_some() || dst_transition(&timezone, end).is_some())
    {
        return Err(invalid());
    }
    if b.attendees.len() > MAX_ATTENDEES {
        return Err(invalid());
    }
    let mut attendees: Vec<String> = Vec::with_capacity(b.attendees.len());
    for raw in &b.attendees {
        let email = raw.trim().to_lowercase();
        if !valid_compose_address(&email) {
            return Err(invalid());
        }
        if !attendees.contains(&email) {
            attendees.push(email);
        }
    }
    let recurrence = Recurrence::parse(&b.recurrence).ok_or_else(invalid)?;
    // A carried opaque rule must pass the full grammar check
    // (known fields, bounded interval/count/until/byDay, no
    // secondly/minutely). Binding it to the stored rule is
    // checked on update; create refuses a carried rule.
    if let Some(rule) = &b.recurrence_rule {
        if !validate_recurrence_rule(rule) {
            return Err(invalid());
        }
    }
    if let Some(minutes) = b.reminder_minutes {
        if !(0..=MAX_REMINDER_MINUTES).contains(&minutes) {
            return Err(invalid());
        }
    }
    let clean = |v: Option<String>, max: usize| -> Result<Option<String>, ApiError> {
        match v {
            Some(text) if text.chars().count() > max => Err(invalid()),
            Some(text) => Ok(Some(text.trim().to_string()).filter(|t| !t.is_empty())),
            None => Ok(None),
        }
    };
    Ok(CalendarEventInput {
        title,
        start: format_local(start),
        end: format_local(end),
        all_day: b.all_day,
        timezone,
        location: clean(b.location, MAX_LOCATION_CHARS)?,
        description: clean(b.description, MAX_DESCRIPTION_CHARS)?,
        attendees,
        recurrence,
        recurrence_rule: b.recurrence_rule,
        reminder_minutes: b.reminder_minutes,
    })
}

/// Attendee notification mail, through the same delivery decision
/// as a compose send (relay for external recipients when one is
/// configured, JMAP submission otherwise) but without the undo
/// queue: the event already exists, so the invite goes now. The
/// hourly send quota still applies, reserved the same way the
/// dispatcher reserves it. Any failure is `false`, never an error:
/// a failed invite must not fail event creation.
/// Which attendee notification goes out: a new invitation, an
/// update to current attendees, or a cancellation (deleted
/// event, or attendees removed by an edit).
#[derive(Clone, Copy, PartialEq, Eq)]
enum InviteKind {
    Invitation,
    Updated,
    Cancelled,
}

/// Subject and body for one notification kind. Split per
/// recipient group on edit (see `update_recipients`): a
/// newly added attendee gets the invitation wording, never
/// "updated" for an event they were not on.
fn invite_message(input: &CalendarEventInput, kind: InviteKind) -> (String, String) {
    let when = if input.all_day {
        format!(
            "{} (all day, {})",
            input.start.get(..10).unwrap_or(&input.start),
            input.timezone
        )
    } else {
        format!(
            "{} to {} ({})",
            input.start.replace('T', " "),
            input.end.replace('T', " "),
            input.timezone
        )
    };
    let lead = match kind {
        InviteKind::Invitation => format!("You are invited to \"{}\".", input.title),
        InviteKind::Updated => format!("The event \"{}\" was updated.", input.title),
        InviteKind::Cancelled => {
            format!("The event \"{}\" was cancelled.", input.title)
        }
    };
    let mut text = format!("{lead}\n\nWhen: {when}\n");
    if input.recurrence_rule.is_some() || input.recurrence != Recurrence::None {
        let frequency = input
            .recurrence_rule
            .as_ref()
            .and_then(|r| r["frequency"].as_str())
            .unwrap_or_else(|| input.recurrence.as_str());
        text += &format!("Repeats: {frequency}.\n");
    }
    if let Some(location) = &input.location {
        text += &format!("Where: {location}\n");
    }
    if let Some(description) = &input.description {
        text += &format!("\n{description}\n");
    }
    let subject = clean_subject(&format!(
        "{}: {}",
        match kind {
            InviteKind::Invitation => "Invitation",
            InviteKind::Updated => "Updated invitation",
            InviteKind::Cancelled => "Cancelled",
        },
        input.title
    ));
    (subject, text)
}

/// Recipient groups for an edit, in input order: newly added
/// attendees (invitation), continuing attendees (update), and
/// removed attendees (cancellation). Case-insensitive, like
/// participant matching in the mail crate.
fn update_recipients(
    existing: &[String],
    updated: &[String],
) -> (Vec<String>, Vec<String>, Vec<String>) {
    let has = |list: &[String], email: &str| list.iter().any(|a| a.eq_ignore_ascii_case(email));
    let added = updated
        .iter()
        .filter(|a| !has(existing, a))
        .cloned()
        .collect();
    let continuing = updated
        .iter()
        .filter(|a| has(existing, a))
        .cloned()
        .collect();
    let removed = existing
        .iter()
        .filter(|a| !has(updated, a))
        .cloned()
        .collect();
    (added, continuing, removed)
}

async fn send_invite(
    s: &AppState,
    u: &CurrentUser,
    mb: &OwnedMailbox,
    creds: &Creds,
    input: &CalendarEventInput,
    kind: InviteKind,
) -> bool {
    let (subject, text) = invite_message(input, kind);
    let compose = Compose {
        from: mb.email.clone(),
        to: input.attendees.clone(),
        subject,
        text,
        ..Default::default()
    };
    let external = crate::compose::first_external(s, &compose).is_some();
    if external && s.relay.is_none() && !s.config.send_external {
        tracing::warn!("calendar invite not sent: external sending disabled");
        return false;
    }
    // Reserve one hourly send slot per attendee (L4), exactly
    // like dispatch reserves per send, so a 50-attendee invite
    // cannot draw one slot and deliver 50 mails, and a
    // create/delete cycle burns quota per recipient. All or
    // nothing: a refused or failed reservation means no invite.
    let subject = iris_auth::hash_token(&format!("send:{}", u.user_id));
    let slot_id = uuid::Uuid::new_v4().to_string();
    let now = chrono::Utc::now();
    let reserved = iris_database::sending::reserve_send_slots(
        &s.pool,
        &slot_id,
        &subject,
        &crate::temp::ts(now),
        &crate::temp::ts(now - chrono::Duration::hours(1)),
        SENDS_PER_HOUR,
        input.attendees.len() as i64,
    )
    .await;
    if !matches!(reserved, Ok(true)) {
        tracing::warn!("calendar invite not sent: send quota reservation refused");
        return false;
    }
    let sent = match (&s.relay, external) {
        (Some(relay), true) => match relay.send(&compose).await {
            Ok(_) => {
                // Filed in Sent afterwards; a failed copy does not
                // undo a delivered invite.
                if let Err(e) = s
                    .jmap
                    .store_sent(&creds.user, &creds.pass, &mb.account_id, &compose, None)
                    .await
                {
                    tracing::error!("calendar invite Sent copy failed: {e}");
                }
                Ok(())
            }
            Err(e) => Err(e),
        },
        _ => {
            s.jmap
                .send(&creds.user, &creds.pass, &mb.account_id, &compose, None)
                .await
        }
    };
    if let Err(e) = sent {
        tracing::warn!("calendar invite send failed: {e}");
        if let Err(e) = iris_database::sending::refund_send_slots(&s.pool, &slot_id).await {
            tracing::warn!("calendar invite send-slot refund failed: {e}");
        }
        return false;
    }
    true
}

async fn audit_event(
    s: &AppState,
    u: &CurrentUser,
    action: &str,
    mailbox_id: &str,
    calendar_id: &str,
    event_id: &str,
    attendees: usize,
) {
    // Ids and counts only: never the title, description, or
    // attendee addresses.
    crate::audit::record(
        &s.pool,
        Some(&u.user_id),
        &u.email,
        action,
        Some("calendar_event"),
        Some(event_id),
        json!({
            "mailbox_id": mailbox_id,
            "calendar_id": calendar_id,
            "event_id": event_id,
            "attendees": attendees,
        }),
        Some(&u.ip),
    )
    .await;
}

/// POST .../events — create, then invite attendees by mail.
/// A carried recurrence rule is refused: a new event gets the
/// contract enum only, foreign rules round-trip on update.
pub(crate) async fn create_event(
    State(s): S,
    Extension(u): Extension<CurrentUser>,
    Path((mailbox_id, calendar_id)): Path<(String, String)>,
    Json(b): Json<EventBody>,
) -> ApiResult {
    let (mb, creds) = resolve(&s, &u, &mailbox_id, true).await?;
    let input = validate(b)?;
    if input.recurrence_rule.is_some() {
        return Err(invalid());
    }
    // Same per-calendar lock the booking path holds from slot
    // recheck to event create (M2): a manual event cannot land
    // inside that window and double-book a guest. Released
    // before the invite mail.
    let guard = crate::booking::calendar_lock(&mailbox_id, &calendar_id).await?;
    let (event, reread_ok) = s
        .jmap
        .create_event_detailed(
            &creds.user,
            &creds.pass,
            &mb.account_id,
            &calendar_id,
            &input,
        )
        .await?;
    audit_event(
        &s,
        &u,
        crate::audit::CALENDAR_EVENT_CREATE,
        &mailbox_id,
        &calendar_id,
        &event.id,
        input.attendees.len(),
    )
    .await;
    crate::booking::invalidate_slot_cache();
    drop(guard);
    let invite_sent = if input.attendees.is_empty() {
        false
    } else {
        send_invite(&s, &u, &mb, &creds, &input, InviteKind::Invitation).await
    };
    let partial = !reread_ok || (!input.attendees.is_empty() && !invite_sent);
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "event": event,
            "invite_sent": invite_sent,
            "partial": partial,
        })),
    )
        .into_response())
}

/// PATCH .../events/:event_id — full-field replace. Attendees
/// are notified per group: newly added attendees get an
/// invitation, continuing attendees the update, removed
/// attendees a cancellation. The response marks partial
/// success (re-read or notification failure) instead of a
/// plain 200 that looks complete.
pub(crate) async fn update_event(
    State(s): S,
    Extension(u): Extension<CurrentUser>,
    Path((mailbox_id, calendar_id, event_id)): Path<(String, String, String)>,
    Json(b): Json<EventBody>,
) -> ApiResult {
    let (mb, creds) = resolve(&s, &u, &mailbox_id, true).await?;
    let recurrence_changed = b.recurrence_changed;
    let input = validate(b)?;
    // Per-calendar booking lock (M2), as in create: the read,
    // the mutation, and the slot-cache invalidation serialize
    // against a guest booking recheck on this calendar.
    let guard = crate::booking::calendar_lock(&mailbox_id, &calendar_id).await?;
    // Verify the event lives in the named calendar, and bind
    // any carried recurrence rule to the stored rule: an equal
    // rule round-trips, a different one is a swap, and no
    // carried rule over a foreign stored rule is refused
    // unless the user deliberately changed the repeat option.
    let existing = s
        .jmap
        .get_event(
            &creds.user,
            &creds.pass,
            &mb.account_id,
            &calendar_id,
            &event_id,
        )
        .await?
        .ok_or(ApiError(StatusCode::NOT_FOUND, "not_found"))?;
    if existing.calendar_id != calendar_id {
        return Err(ApiError(StatusCode::NOT_FOUND, "not_found"));
    }
    match (&existing.recurrence_rule, &input.recurrence_rule) {
        (Some(stored), Some(carried)) if stored == carried => {}
        (_, Some(_)) => return Err(invalid()),
        (Some(stored), None) if !recurrence_rule_supported(stored) && !recurrence_changed => {
            return Err(ApiError(StatusCode::BAD_REQUEST, "unsupported_recurrence"));
        }
        _ => {}
    }
    let (event, reread_ok) = s
        .jmap
        .update_event_detailed(
            &creds.user,
            &creds.pass,
            &mb.account_id,
            &calendar_id,
            &event_id,
            &input,
            recurrence_changed,
        )
        .await?;
    audit_event(
        &s,
        &u,
        crate::audit::CALENDAR_EVENT_UPDATE,
        &mailbox_id,
        &calendar_id,
        &event.id,
        input.attendees.len(),
    )
    .await;
    crate::booking::invalidate_slot_cache();
    drop(guard);
    // Per-recipient kind: added attendees get an invitation,
    // continuing attendees the update, removed the cancel.
    let (added, continuing, removed) = update_recipients(&existing.attendees, &input.attendees);
    let mut invite_sent = true;
    let mut notified = false;
    for (recipients, kind) in [
        (added, InviteKind::Invitation),
        (continuing, InviteKind::Updated),
        (removed, InviteKind::Cancelled),
    ] {
        if recipients.is_empty() {
            continue;
        }
        notified = true;
        let mut mail = input.clone();
        mail.attendees = recipients;
        invite_sent &= send_invite(&s, &u, &mb, &creds, &mail, kind).await;
    }
    let partial = !reread_ok || (notified && !invite_sent);
    Ok(Json(json!({
        "event": event,
        "invite_sent": notified && invite_sent,
        "partial": partial,
    }))
    .into_response())
}

/// DELETE .../events/:event_id — attendees get a cancellation
/// mail. With attendees the response is 200 with the
/// notification outcome (partial when the mail failed); with
/// none it stays 204.
pub(crate) async fn delete_event(
    State(s): S,
    Extension(u): Extension<CurrentUser>,
    Path((mailbox_id, calendar_id, event_id)): Path<(String, String, String)>,
) -> ApiResult {
    let (mb, creds) = resolve(&s, &u, &mailbox_id, true).await?;
    // Per-calendar booking lock (M2), as in create.
    let guard = crate::booking::calendar_lock(&mailbox_id, &calendar_id).await?;
    let existing = s
        .jmap
        .get_event(
            &creds.user,
            &creds.pass,
            &mb.account_id,
            &calendar_id,
            &event_id,
        )
        .await?
        .ok_or(ApiError(StatusCode::NOT_FOUND, "not_found"))?;
    if existing.calendar_id != calendar_id {
        return Err(ApiError(StatusCode::NOT_FOUND, "not_found"));
    }
    s.jmap
        .delete_event(
            &creds.user,
            &creds.pass,
            &mb.account_id,
            &calendar_id,
            &event_id,
        )
        .await?;
    audit_event(
        &s,
        &u,
        crate::audit::CALENDAR_EVENT_DELETE,
        &mailbox_id,
        &calendar_id,
        &event_id,
        existing.attendees.len(),
    )
    .await;
    crate::booking::invalidate_slot_cache();
    drop(guard);
    if existing.attendees.is_empty() {
        return Ok(StatusCode::NO_CONTENT.into_response());
    }
    let input = CalendarEventInput {
        title: existing.title.clone(),
        start: existing.start.clone(),
        end: existing.end.clone(),
        all_day: existing.all_day,
        timezone: existing.timezone.clone(),
        location: existing.location.clone(),
        description: existing.description.clone(),
        attendees: existing.attendees.clone(),
        recurrence: existing.recurrence,
        recurrence_rule: existing.recurrence_rule.clone(),
        reminder_minutes: existing.reminder_minutes,
    };
    let invite_sent = send_invite(&s, &u, &mb, &creds, &input, InviteKind::Cancelled).await;
    Ok(Json(json!({
        "deleted": true,
        "invite_sent": invite_sent,
        "partial": !invite_sent,
    }))
    .into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn body() -> EventBody {
        EventBody {
            title: "Standup".into(),
            start: "2026-10-01T12:00:00".into(),
            end: "2026-10-01T13:00:00".into(),
            all_day: false,
            timezone: "Europe/Rome".into(),
            location: None,
            description: None,
            attendees: vec![],
            recurrence: "none".into(),
            recurrence_rule: None,
            recurrence_changed: false,
            reminder_minutes: None,
        }
    }

    fn assert_invalid(b: EventBody) {
        let err = validate(b).expect_err("must be rejected");
        assert_eq!(err.0, StatusCode::BAD_REQUEST);
        assert_eq!(err.1, "invalid_event");
    }

    #[test]
    fn valid_event_passes_and_normalizes() {
        let mut b = body();
        b.title = "  Standup  ".into();
        b.attendees = vec![" B@Example.com ".into(), "b@example.com".into()];
        b.recurrence = "weekly".into();
        b.reminder_minutes = Some(15);
        let input = validate(b).unwrap();
        assert_eq!(input.title, "Standup");
        assert_eq!(input.attendees, vec!["b@example.com"]);
        assert_eq!(input.recurrence, Recurrence::Weekly);
        assert_eq!(input.reminder_minutes, Some(15));
    }

    #[test]
    fn validation_rejects_bad_fields() {
        let mut b = body();
        b.title = "   ".into();
        assert_invalid(b);
        let mut b = body();
        b.title = "x".repeat(MAX_TITLE_CHARS + 1);
        assert_invalid(b);
        let mut b = body();
        b.end = b.start.clone(); // timed, zero length
        assert_invalid(b);
        let mut b = body();
        b.end = "2026-10-01T11:00:00".into();
        assert_invalid(b);
        let mut b = body();
        b.start = "not-a-date".into();
        assert_invalid(b);
        let mut b = body();
        b.timezone = String::new();
        assert_invalid(b);
        let mut b = body();
        b.timezone = "x".repeat(MAX_TIMEZONE_CHARS + 1);
        assert_invalid(b);
        let mut b = body();
        b.attendees = vec!["not-an-email".into()];
        assert_invalid(b);
        let mut b = body();
        b.attendees = (0..=MAX_ATTENDEES)
            .map(|i| format!("u{i}@example.com"))
            .collect();
        assert_invalid(b);
        let mut b = body();
        b.recurrence = "yearly".into();
        assert_invalid(b);
        // Unknown timezone and CRLF title are refused.
        let mut b = body();
        b.timezone = "Mars/Olympus".into();
        assert_invalid(b);
        let mut b = body();
        b.timezone = String::new();
        assert_invalid(b);
        let mut b = body();
        b.title = "Hi\r\nBcc: x@example.com".into();
        assert_invalid(b);
        // A carried foreign rule validates; junk does not.
        let mut b = body();
        b.recurrence_rule = Some(json!({ "frequency": "yearly", "interval": 2 }));
        assert!(validate(b).is_ok());
        let mut b = body();
        b.recurrence_rule = Some(json!({ "frequency": "sometimes" }));
        assert_invalid(b);
        let mut b = body();
        b.reminder_minutes = Some(-1);
        assert_invalid(b);
        let mut b = body();
        b.reminder_minutes = Some(MAX_REMINDER_MINUTES + 1);
        assert_invalid(b);
    }

    #[test]
    fn all_day_same_day_is_valid() {
        let mut b = body();
        b.all_day = true;
        b.start = "2026-12-25".into();
        b.end = "2026-12-25".into();
        // Normalized to the exclusive end, never P0D.
        let input = validate(b).unwrap();
        assert_eq!(input.start, "2026-12-25T00:00:00");
        assert_eq!(input.end, "2026-12-26T00:00:00");
        // A time-of-day on an all-day event is forced to
        // midnight, not stored.
        let mut b = body();
        b.all_day = true;
        b.start = "2026-12-25T15:30:00".into();
        b.end = "2026-12-26T09:00:00".into();
        let input = validate(b).unwrap();
        assert_eq!(input.start, "2026-12-25T00:00:00");
        assert_eq!(input.end, "2026-12-26T00:00:00");
        // Reminder bounds are inclusive.
        let mut b = body();
        b.reminder_minutes = Some(0);
        assert!(validate(b).is_ok());
        let mut b = body();
        b.reminder_minutes = Some(MAX_REMINDER_MINUTES);
        assert!(validate(b).is_ok());
    }
    #[test]
    fn full_iana_timezones_accepted() {
        for tz in [
            "America/Detroit",
            "Asia/Ulaanbaatar",
            "Asia/Jakarta",
            "Europe/Kyiv",
            "Pacific/Chatham",
            "UTC",
            // Modern names browsers offer.
            "Asia/Ho_Chi_Minh",
            "Asia/Kathmandu",
            "Asia/Yangon",
            "America/Argentina/Buenos_Aires",
            "Atlantic/Faroe",
            "Africa/Asmara",
            "America/Nuuk",
            "Asia/Choibalsan",
            "Europe/Nicosia",
            "Pacific/Kanton",
            // Legacy aliases of the same zones.
            "Atlantic/Faeroe",
            "Asia/Saigon",
            "Asia/Katmandu",
            "Asia/Rangoon",
            "America/Buenos_Aires",
            "America/Indianapolis",
            "America/Louisville",
            "Europe/Kiev",
            "US/Eastern",
            "Canada/Pacific",
            "Etc/GMT+7",
        ] {
            let mut b = body();
            b.timezone = tz.into();
            assert!(validate(b).is_ok(), "{tz}");
        }
        assert!(KNOWN_TIMEZONES.windows(2).all(|w| w[0] < w[1]));
        assert!(KNOWN_TIMEZONES.len() >= 590);
    }

    #[test]
    fn dst_transition_hour_per_eu_zone() {
        // 2026 EU transitions: spring Sun 2026-03-29, fall Sun
        // 2026-10-25, both 01:00 UTC. (tz, spring valid start,
        // spring gap start, fall valid start, fall overlap
        // start); each event lasts one hour.
        let cases = [
            // Azores (std -01): gap/overlap 00:00-01:00.
            ("Atlantic/Azores", "01:30", "00:30", "01:30", "00:30"),
            // Lisbon/Faroe (std 00): 01:00-02:00.
            ("Europe/Lisbon", "02:30", "01:30", "02:30", "01:30"),
            ("Atlantic/Faroe", "02:30", "01:30", "00:30", "01:30"),
            ("Atlantic/Faeroe", "02:30", "01:30", "00:30", "01:30"),
            ("Atlantic/Canary", "02:30", "01:30", "02:30", "01:30"),
            // Central (std +01): 02:00-03:00.
            ("Europe/Rome", "03:30", "02:30", "03:30", "02:30"),
            // Athens/Nicosia (std +02): 03:00-04:00. 02:30 is a
            // valid spring/fall wall time there.
            ("Europe/Athens", "02:30", "03:30", "02:30", "03:30"),
            ("Asia/Nicosia", "02:30", "03:30", "02:30", "03:30"),
            ("Europe/Nicosia", "02:30", "03:30", "02:30", "03:30"),
        ];
        for (tz, spring_ok, spring_gap, fall_ok, fall_amb) in cases {
            for (date, ok, bad) in [
                ("2026-03-29", spring_ok, spring_gap),
                ("2026-10-25", fall_ok, fall_amb),
            ] {
                let mut b = body();
                b.timezone = tz.into();
                // 29-minute event inside the same hour, so the
                // end cannot stray into the transition hour.
                b.start = format!("{date}T{ok}:00");
                b.end = format!("{date}T{}:59:00", &ok[..2]);
                assert!(validate(b).is_ok(), "{tz} {date} {ok} must be valid");
                let mut b = body();
                b.timezone = tz.into();
                b.start = format!("{date}T{bad}:00");
                b.end = format!("{date}T{}:59:00", &bad[..2]);
                assert_invalid(b);
            }
        }
        // Simferopol has no DST: EU transition hours are fine.
        for date in ["2026-03-29", "2026-10-25"] {
            let mut b = body();
            b.timezone = "Europe/Simferopol".into();
            b.start = format!("{date}T02:30:00");
            b.end = format!("{date}T03:30:00");
            assert!(validate(b).is_ok(), "Simferopol {date}");
        }
        // Famagusta is permanent UTC+3 since 2016, no DST:
        // 03:xx on EU transition Sundays is a valid wall time.
        for date in ["2026-03-29", "2026-10-25"] {
            let mut b = body();
            b.timezone = "Asia/Famagusta".into();
            b.start = format!("{date}T03:30:00");
            b.end = format!("{date}T04:30:00");
            assert!(validate(b).is_ok(), "Famagusta {date}");
        }
        // Indianapolis/Louisville follow US rules.
        for tz in [
            "America/Indianapolis",
            "America/Louisville",
            "America/Indiana/Indianapolis",
            "America/Kentucky/Louisville",
        ] {
            for (start, end) in [
                ("2026-03-08T02:30:00", "2026-03-08T03:30:00"),
                ("2026-11-01T01:30:00", "2026-11-01T02:30:00"),
            ] {
                let mut b = body();
                b.timezone = tz.into();
                b.start = start.into();
                b.end = end.into();
                assert_invalid(b);
            }
        }
    }

    #[test]
    fn update_recipients_split_invitation_from_update() {
        let existing = vec!["bob@example.com".to_string(), "gone@example.com".into()];
        let updated = vec!["BOB@example.com".to_string(), "new@example.com".into()];
        let (added, continuing, removed) = update_recipients(&existing, &updated);
        assert_eq!(added, vec!["new@example.com"]);
        assert_eq!(continuing, vec!["BOB@example.com"]);
        assert_eq!(removed, vec!["gone@example.com"]);
        // Subject/body follow the group: the new attendee is
        // invited, not told the event "was updated".
        let input = validate(body()).unwrap();
        let (subject, text) = invite_message(&input, InviteKind::Invitation);
        assert_eq!(subject, "Invitation: Standup");
        assert!(text.starts_with("You are invited"), "{text}");
        let (subject, text) = invite_message(&input, InviteKind::Updated);
        assert_eq!(subject, "Updated invitation: Standup");
        assert!(text.contains("was updated"), "{text}");
    }

    #[test]
    fn dst_gap_and_ambiguous_rejected() {
        // US spring forward 2026-03-08 02:30 does not exist in
        // New York; fall back 2026-11-01 01:30 happens twice.
        for (start, end) in [
            ("2026-03-08T02:30:00", "2026-03-08T03:30:00"),
            ("2026-11-01T01:30:00", "2026-11-01T02:30:00"),
        ] {
            let mut b = body();
            b.timezone = "America/New_York".into();
            b.start = start.into();
            b.end = end.into();
            assert_invalid(b);
        }
        // EU: 2026-03-29 02:30 gap, 2026-10-25 02:30 repeated.
        for (start, end) in [
            ("2026-03-29T02:30:00", "2026-03-29T03:30:00"),
            ("2026-10-25T02:30:00", "2026-10-25T03:30:00"),
        ] {
            let mut b = body();
            b.timezone = "Europe/Rome".into();
            b.start = start.into();
            b.end = end.into();
            assert_invalid(b);
        }
        // The same wall times are fine in a no-DST zone, and an
        // all-day event on a transition date is fine.
        let mut b = body();
        b.timezone = "Asia/Jakarta".into();
        b.start = "2026-03-08T02:30:00".into();
        b.end = "2026-03-08T03:30:00".into();
        assert!(validate(b).is_ok());
        let mut b = body();
        b.all_day = true;
        b.timezone = "America/New_York".into();
        b.start = "2026-03-08".into();
        b.end = "2026-03-08".into();
        assert!(validate(b).is_ok());
    }

    #[test]
    fn duration_bound_and_rule_grammar() {
        let mut b = body();
        b.start = "2026-01-01T09:00:00".into();
        b.end = "2032-01-02T09:00:00".into();
        assert_invalid(b);
        for rule in [
            json!({ "frequency": "secondly" }),
            json!({ "frequency": "daily", "interval": 0 }),
            json!({ "frequency": "daily", "count": -3 }),
            json!({ "frequency": "weekly", "byDay": [{ "day": "xx" }] }),
            json!({ "frequency": "daily", "unknown": 1 }),
        ] {
            let mut b = body();
            b.recurrence_rule = Some(rule);
            assert_invalid(b);
        }
        let mut b = body();
        b.recurrence_rule = Some(json!({
            "@type": "RecurrenceRule", "frequency": "yearly",
            "interval": 2, "count": 5,
            "byDay": [{ "@type": "NDay", "day": "mo", "nthOfPeriod": 1 }],
        }));
        assert!(validate(b).is_ok());
    }
}
