-- phpMyAdmin SQL Dump
-- version 5.2.3deb1
-- https://www.phpmyadmin.net/
--
-- Host: localhost:3306
-- Generation Time: Dec 30, 2026 at 12:27 PM
-- Server version: 11.8.6-MariaDB-5ubuntu0.1 from Ubuntu
-- PHP Version: 8.5.4

SET SQL_MODE = "NO_AUTO_VALUE_ON_ZERO";
START TRANSACTION;
SET time_zone = "+00:00";

--
-- Database: `vamp_dev`
--

-- --------------------------------------------------------

--
-- Table structure for table `assets`
--

CREATE TABLE `assets` (
  `assetID` int(11) NOT NULL,
  `assetName` varchar(150) NOT NULL,
  `assetType` enum('WORKSTATION','SERVER','NETWORK_DEVICE','OTHER') NOT NULL,
  `ipAddress` varchar(45) NOT NULL,
  `description` varchar(255) DEFAULT NULL,
  `criticality` enum('CRITICAL','HIGH','MEDIUM','LOW') NOT NULL,
  `networkExposure` enum('INTERNET_FACING','INTERNAL','RESTRICTED','ISOLATED') NOT NULL,
  `assetStatus` enum('ACTIVE','INACTIVE','RETIRED') NOT NULL DEFAULT 'ACTIVE',
  `createdAt` datetime NOT NULL DEFAULT current_timestamp(),
  `updatedAt` datetime DEFAULT NULL ON UPDATE current_timestamp(),
  `retiredAt` datetime DEFAULT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;

-- --------------------------------------------------------

--
-- Table structure for table `roles`
--

CREATE TABLE `roles` (
  `roleID` int(11) NOT NULL,
  `roleName` varchar(50) NOT NULL,
  `description` text DEFAULT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;

-- --------------------------------------------------------

--
-- Table structure for table `scanfindings`
--

CREATE TABLE `scanfindings` (
  `scanFindingID` int(11) NOT NULL,
  `scanID` int(11) NOT NULL,
  `assetVulnerabilityID` int(11) DEFAULT NULL,
  `port` int(11) DEFAULT NULL,
  `protocol` varchar(10) DEFAULT NULL,
  `scannerSeverity` decimal(4,1) DEFAULT NULL,
  `nvtName` varchar(255) DEFAULT NULL,
  `cves` text DEFAULT NULL,
  `solution` text DEFAULT NULL,
  `detectedAt` datetime NOT NULL DEFAULT current_timestamp(),
  `evidence` text DEFAULT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;

-- --------------------------------------------------------

--
-- Table structure for table `scans`
--

CREATE TABLE `scans` (
  `scanID` int(11) NOT NULL,
  `assetID` int(11) NOT NULL,
  `initiatedBy` int(11) NOT NULL,
  `scanType` enum('GVM','NMAP') NOT NULL,
  `scanStatus` enum('PENDING','RUNNING','COMPLETED','FAILED','CANCELLED') NOT NULL DEFAULT 'PENDING',
  `gvmTaskID` varchar(36) DEFAULT NULL,
  `gvmReportID` varchar(36) DEFAULT NULL,
  `startedAt` datetime DEFAULT NULL,
  `completedAt` datetime DEFAULT NULL,
  `findingsCount` int(11) NOT NULL DEFAULT 0,
  `findingsStored` tinyint(1) NOT NULL DEFAULT 0
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;

-- --------------------------------------------------------

--
-- Table structure for table `users`
--

CREATE TABLE `users` (
  `userID` int(11) NOT NULL,
  `roleID` int(11) NOT NULL,
  `username` varchar(50) NOT NULL,
  `email` varchar(255) NOT NULL,
  `passwordHash` varchar(255) NOT NULL,
  `firstName` varchar(50) NOT NULL,
  `lastName` varchar(50) DEFAULT NULL,
  `accountStatus` enum('Active','Inactive','Suspended') NOT NULL DEFAULT 'Active',
  `createdAt` datetime NOT NULL DEFAULT current_timestamp(),
  `lastLogin` datetime DEFAULT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;

--
-- Indexes for dumped tables
--

--
-- Indexes for table `assets`
--
ALTER TABLE `assets`
  ADD PRIMARY KEY (`assetID`);

--
-- Indexes for table `roles`
--
ALTER TABLE `roles`
  ADD PRIMARY KEY (`roleID`),
  ADD UNIQUE KEY `roleName` (`roleName`);

--
-- Indexes for table `scanfindings`
--
ALTER TABLE `scanfindings`
  ADD PRIMARY KEY (`scanFindingID`),
  ADD KEY `fk_scanfindings_scans` (`scanID`);

--
-- Indexes for table `scans`
--
ALTER TABLE `scans`
  ADD PRIMARY KEY (`scanID`),
  ADD KEY `fk_scans_assets` (`assetID`),
  ADD KEY `fk_scans_users` (`initiatedBy`);

--
-- Indexes for table `users`
--
ALTER TABLE `users`
  ADD PRIMARY KEY (`userID`),
  ADD UNIQUE KEY `username` (`username`),
  ADD UNIQUE KEY `email` (`email`),
  ADD KEY `fk_users_roles` (`roleID`);

--
-- AUTO_INCREMENT for dumped tables
--

--
-- AUTO_INCREMENT for table `assets`
--
ALTER TABLE `assets`
  MODIFY `assetID` int(11) NOT NULL AUTO_INCREMENT;

--
-- AUTO_INCREMENT for table `roles`
--
ALTER TABLE `roles`
  MODIFY `roleID` int(11) NOT NULL AUTO_INCREMENT;

--
-- AUTO_INCREMENT for table `scanfindings`
--
ALTER TABLE `scanfindings`
  MODIFY `scanFindingID` int(11) NOT NULL AUTO_INCREMENT;

--
-- AUTO_INCREMENT for table `scans`
--
ALTER TABLE `scans`
  MODIFY `scanID` int(11) NOT NULL AUTO_INCREMENT;

--
-- AUTO_INCREMENT for table `users`
--
ALTER TABLE `users`
  MODIFY `userID` int(11) NOT NULL AUTO_INCREMENT;

--
-- Constraints for dumped tables
--

--
-- Constraints for table `scanfindings`
--
ALTER TABLE `scanfindings`
  ADD CONSTRAINT `fk_scanfindings_scans` FOREIGN KEY (`scanID`) REFERENCES `scans` (`scanID`) ON DELETE CASCADE;

--
-- Constraints for table `scans`
--
ALTER TABLE `scans`
  ADD CONSTRAINT `fk_scans_assets` FOREIGN KEY (`assetID`) REFERENCES `assets` (`assetID`),
  ADD CONSTRAINT `fk_scans_users` FOREIGN KEY (`initiatedBy`) REFERENCES `users` (`userID`);

--
-- Constraints for table `users`
--
ALTER TABLE `users`
  ADD CONSTRAINT `fk_users_roles` FOREIGN KEY (`roleID`) REFERENCES `roles` (`roleID`) ON UPDATE CASCADE;
COMMIT;