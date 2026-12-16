use sea_orm_migration::{prelude::*, sea_orm::ConnectionTrait};

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        // Deleting a failed original must preserve the settled cancel's RGB history.
        manager
            .get_connection()
            .execute_unprepared(
                "ALTER TABLE batch_transfer ADD COLUMN cancel_for_idx INTEGER
                REFERENCES batch_transfer(idx) ON DELETE SET NULL;
             CREATE UNIQUE INDEX idx_batch_transfer_cancel_for ON batch_transfer(cancel_for_idx);",
            )
            .await?;
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .get_connection()
            .execute_unprepared(
                "DROP INDEX idx_batch_transfer_cancel_for;
             ALTER TABLE batch_transfer DROP COLUMN cancel_for_idx;",
            )
            .await?;
        Ok(())
    }
}
