// Copyright © 2024 Microsoft Corporation
//
// SPDX-License-Identifier: Apache-2.0

use std::fs::File;
use std::io::Error as IoError;
use std::path::{Path, PathBuf};
use std::str::FromStr;

#[cfg(test)]
use landlock::make_bitflags;
use landlock::{
    ABI, Access, AccessFs, BitFlags, Compatible, PathBeneath, Ruleset, RulesetAttr, RulesetCreated,
    RulesetCreatedAttr, RulesetError, path_beneath_rules,
};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum LandlockError {
    /// Error creating the ruleset
    #[error("Error creating Landlock ruleset")]
    CreateRuleset(#[source] RulesetError),

    /// Error adding a rule to the ruleset
    #[error("Error adding Landlock rule for {path:?}")]
    AddRule {
        path: PathBuf,
        #[source]
        source: RulesetError,
    },

    /// Error enforcing the ruleset
    #[error("Error restricting process with Landlock ruleset")]
    RestrictSelf(#[source] RulesetError),

    /// Error reading a symbolic link
    #[error("Error reading link {path:?}")]
    ReadLink {
        path: PathBuf,
        #[source]
        source: IoError,
    },

    /// Invalid Landlock access
    #[error("Invalid Landlock access: {0}")]
    InvalidLandlockAccess(String),

    /// Invalid Path
    #[error("Invalid IOMMU group path {0:?}")]
    InvalidPath(PathBuf),
}

// https://docs.rs/landlock/latest/landlock/enum.ABI.html for more info on ABI
static ABI: ABI = ABI::V3;

#[derive(Debug)]
pub(crate) struct LandlockAccess {
    access: BitFlags<AccessFs>,
}

impl FromStr for LandlockAccess {
    type Err = LandlockError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.is_empty() {
            return Err(LandlockError::InvalidLandlockAccess(
                "Access cannot be empty".to_string(),
            ));
        }

        let mut access = BitFlags::<AccessFs>::empty();
        for c in s.chars() {
            match c {
                'r' => access |= AccessFs::from_read(ABI),
                'w' => access |= AccessFs::from_write(ABI),
                _ => {
                    return Err(LandlockError::InvalidLandlockAccess(
                        format!("Invalid access: {c}").to_string(),
                    ));
                }
            }
        }
        Ok(LandlockAccess { access })
    }
}
pub struct Landlock {
    ruleset: RulesetCreated,
}

impl Landlock {
    pub fn new() -> Result<Landlock, LandlockError> {
        let file_access = AccessFs::from_all(ABI);

        let def_ruleset = Ruleset::default()
            .set_compatibility(landlock::CompatLevel::HardRequirement)
            .handle_access(file_access)
            .map_err(LandlockError::CreateRuleset)?
            .set_compatibility(landlock::CompatLevel::HardRequirement);

        // By default, rulesets are created in `BestEffort` mode. This lets Landlock
        // to enable all the supported rules and silently ignore the unsupported ones.
        let ruleset = def_ruleset.create().map_err(LandlockError::CreateRuleset)?;

        Ok(Landlock { ruleset })
    }

    pub(crate) fn add_rule(
        &mut self,
        path: &Path,
        access: BitFlags<AccessFs>,
    ) -> Result<(), LandlockError> {
        // path_beneath_rules in landlock crate handles file and directory access rules.
        // Incoming path/s are passed to path_beneath_rules, so that we don't
        // have to worry about the type of the path.
        let paths = vec![&path];
        let path_beneath_rules = path_beneath_rules(paths, access);
        self.ruleset
            .as_mut()
            .add_rules(path_beneath_rules)
            .map_err(|e| LandlockError::AddRule {
                path: path.to_path_buf(),
                source: e,
            })?;
        Ok(())
    }

    pub(crate) fn add_rule_with_access(
        &mut self,
        path: &Path,
        access: &str,
    ) -> Result<(), LandlockError> {
        self.add_rule(path, access.parse::<LandlockAccess>()?.access)?;
        Ok(())
    }

    pub(crate) fn add_file_rule(&mut self, file: File, access: &str) -> Result<(), LandlockError> {
        let access = access.parse::<LandlockAccess>()?.access & AccessFs::from_file(ABI);
        self.ruleset
            .as_mut()
            .add_rule(PathBeneath::new(file, access))
            .map_err(LandlockError::ManageRuleset)?;
        Ok(())
    }

    pub fn restrict_self(self) -> Result<(), LandlockError> {
        self.ruleset
            .restrict_self()
            .map_err(LandlockError::RestrictSelf)?;
        Ok(())
    }
}

#[test]
fn test_parse_access() {
    // These access rights could change in future versions of Landlock. Listing
    // them here explicitly to raise their visibility during code reviews.
    let read_access = make_bitflags!(AccessFs::{
        Execute
        | ReadFile
        | ReadDir
    });
    let write_access = make_bitflags!(AccessFs::{
        WriteFile
        | RemoveDir
        | RemoveFile
        | MakeChar
        | MakeDir
        | MakeReg
        | MakeSock
        | MakeFifo
        | MakeBlock
        | MakeSym
        | Refer
        | Truncate
    });
    let landlock_access = "rw".parse::<LandlockAccess>().unwrap();
    assert_eq!(landlock_access.access, read_access | write_access);

    let landlock_access = "r".parse::<LandlockAccess>().unwrap();
    assert_eq!(landlock_access.access, read_access);

    let landlock_access = "w".parse::<LandlockAccess>().unwrap();
    assert_eq!(landlock_access.access, write_access);

    "".parse::<LandlockAccess>().unwrap_err();
}
