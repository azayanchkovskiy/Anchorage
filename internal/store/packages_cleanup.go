package store

func init() {
	// R9-2: before store.PublishArtifact (round 9) a package version was
	// published with two separate INSERTs, so a failure between them could
	// leave an artifacts row without artifact_files. Such a hosted Composer /
	// Go version answered 503 "being published" forever and could not be
	// uploaded again (409, immutable). Remove those rows once. Docker
	// artifacts legitimately have no artifact_files rows (their content is in
	// docker_* tables) and are never touched. The composer_names triggers
	// keep the name reservation and bump "changed"; scan rows cascade. The
	// rows have no files, so there are no blobs to delete.
	RegisterMigration(301, "packages_drop_fileless_versions", `
DELETE FROM artifacts
 WHERE format IN ('pypi', 'composer', 'go')
   AND NOT EXISTS (SELECT 1 FROM artifact_files f WHERE f.artifact_id = artifacts.id);
`)
}
