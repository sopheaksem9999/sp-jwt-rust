use laravel::db::Driver;

/// The SQL dialects the token store speaks. MariaDB uses the MySQL dialect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dialect {
    Postgres,
    Mysql,
    Sqlite,
}

impl Dialect {
    pub fn from_driver(driver: Driver) -> Self {
        match driver {
            Driver::Postgres => Self::Postgres,
            Driver::MySql | Driver::MariaDb => Self::Mysql,
            Driver::Sqlite => Self::Sqlite,
        }
    }

    /// The placeholder of the `n`th (1-based) bound parameter: `$n` on PostgreSQL, `?` elsewhere.
    pub(crate) fn ph(self, n: usize) -> String {
        match self {
            Self::Postgres => format!("${n}"),
            Self::Mysql | Self::Sqlite => "?".to_owned(),
        }
    }

    /// `p1, p2, ...` placeholders for `count` parameters starting at 1.
    pub(crate) fn list(self, count: usize) -> String {
        (1..=count)
            .map(|n| self.ph(n))
            .collect::<Vec<_>>()
            .join(", ")
    }
}
