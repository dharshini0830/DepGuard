-- CreateTable
CREATE TABLE `Scan` (
    `id` INTEGER NOT NULL AUTO_INCREMENT,
    `projectName` VARCHAR(191) NOT NULL,
    `lockfileVersion` INTEGER NULL,
    `totalPackages` INTEGER NOT NULL,
    `directDependencies` INTEGER NOT NULL,
    `transitiveDependencies` INTEGER NOT NULL,
    `vulnerabilityCount` INTEGER NOT NULL,
    `completedPackages` INTEGER NOT NULL,
    `failedPackages` INTEGER NOT NULL,
    `skippedPackages` INTEGER NOT NULL,
    `packages` JSON NOT NULL,
    `createdAt` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),

    PRIMARY KEY (`id`)
) DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
