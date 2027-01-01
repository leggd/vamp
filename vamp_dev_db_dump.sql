-- phpMyAdmin SQL Dump
-- version 5.2.3deb1
-- https://www.phpmyadmin.net/
--
-- Host: localhost:3306
-- Generation Time: Jan 01, 2027 at 12:50 PM
-- Server version: 11.8.6-MariaDB-5ubuntu0.1 from Ubuntu
-- PHP Version: 8.5.4

SET SQL_MODE = "NO_AUTO_VALUE_ON_ZERO";
START TRANSACTION;
SET time_zone = "+00:00";


/*!40101 SET @OLD_CHARACTER_SET_CLIENT=@@CHARACTER_SET_CLIENT */;
/*!40101 SET @OLD_CHARACTER_SET_RESULTS=@@CHARACTER_SET_RESULTS */;
/*!40101 SET @OLD_COLLATION_CONNECTION=@@COLLATION_CONNECTION */;
/*!40101 SET NAMES utf8mb4 */;

--
-- Database: `vamp_dev`
--
CREATE DATABASE IF NOT EXISTS `vamp_dev` DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_uca1400_ai_ci;
USE `vamp_dev`;

-- --------------------------------------------------------

--
-- Table structure for table `assetinformationals`
--

CREATE TABLE `assetinformationals` (
  `assetInformationalID` int(11) NOT NULL,
  `assetID` int(11) NOT NULL,
  `informationalName` varchar(255) NOT NULL,
  `description` text DEFAULT NULL,
  `firstDetected` datetime NOT NULL DEFAULT current_timestamp(),
  `lastDetected` datetime NOT NULL DEFAULT current_timestamp()
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;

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

--
-- Dumping data for table `assets`
--

INSERT INTO `assets` (`assetID`, `assetName`, `assetType`, `ipAddress`, `description`, `criticality`, `networkExposure`, `assetStatus`, `createdAt`, `updatedAt`, `retiredAt`) VALUES
(1, 'Metasploitable2', 'WORKSTATION', '10.0.96.56', 'Metasploitable2', 'CRITICAL', 'INTERNET_FACING', 'ACTIVE', '2026-12-30 10:37:31', NULL, NULL),
(2, 'Metasploitable3', 'WORKSTATION', '10.0.96.42', 'Metasploitable3', 'CRITICAL', 'INTERNET_FACING', 'ACTIVE', '2026-12-30 10:37:45', NULL, NULL),
(3, 'MetasploitableWinSrv', 'WORKSTATION', '10.0.96.57', 'MetasploitableWinSrv', 'CRITICAL', 'INTERNET_FACING', 'ACTIVE', '2026-12-30 10:38:10', NULL, NULL);

-- --------------------------------------------------------

--
-- Table structure for table `assetsecurityfindings`
--

CREATE TABLE `assetsecurityfindings` (
  `assetSecurityFindingID` int(11) NOT NULL,
  `assetID` int(11) NOT NULL,
  `findingName` varchar(255) NOT NULL,
  `description` text DEFAULT NULL,
  `threat` varchar(20) DEFAULT NULL,
  `firstDetected` datetime NOT NULL DEFAULT current_timestamp(),
  `lastDetected` datetime NOT NULL DEFAULT current_timestamp()
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;

-- --------------------------------------------------------

--
-- Table structure for table `assetvulnerabilities`
--

CREATE TABLE `assetvulnerabilities` (
  `assetVulnerabilityID` int(11) NOT NULL,
  `assetID` int(11) NOT NULL,
  `vulnerabilityID` int(11) NOT NULL,
  `findingStatus` enum('OPEN','IN_PROGRESS','RESOLVED','ACCEPTED') NOT NULL DEFAULT 'OPEN',
  `firstDetected` datetime NOT NULL,
  `lastDetected` datetime NOT NULL,
  `resolvedAt` datetime DEFAULT NULL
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

--
-- Dumping data for table `roles`
--

INSERT INTO `roles` (`roleID`, `roleName`, `description`) VALUES
(1, 'ADMIN', 'Administrator role');

-- --------------------------------------------------------

--
-- Table structure for table `scanfindings`
--

CREATE TABLE `scanfindings` (
  `scanFindingID` int(11) NOT NULL,
  `scanID` int(11) NOT NULL,
  `assetVulnerabilityID` int(11) DEFAULT NULL,
  `assetInformationalID` int(11) DEFAULT NULL,
  `findingType` enum('SECURITY','INFORMATIONAL') NOT NULL,
  `threat` varchar(20) DEFAULT NULL,
  `port` int(11) DEFAULT NULL,
  `protocol` varchar(10) DEFAULT NULL,
  `scannerSeverity` decimal(4,1) DEFAULT NULL,
  `cvssBase` decimal(4,1) DEFAULT NULL,
  `cvssVersion` varchar(10) DEFAULT NULL,
  `cvssVector` varchar(255) DEFAULT NULL,
  `qod` smallint(5) UNSIGNED DEFAULT NULL,
  `nvtOID` varchar(100) DEFAULT NULL,
  `nvtName` varchar(255) DEFAULT NULL,
  `nvtFamily` varchar(150) DEFAULT NULL,
  `cves` text DEFAULT NULL,
  `description` text DEFAULT NULL,
  `summary` text DEFAULT NULL,
  `insight` text DEFAULT NULL,
  `affected` text DEFAULT NULL,
  `impact` text DEFAULT NULL,
  `vulnDetect` text DEFAULT NULL,
  `solution` text DEFAULT NULL,
  `solutionType` varchar(50) DEFAULT NULL,
  `detectedAt` datetime NOT NULL DEFAULT current_timestamp(),
  `evidence` text DEFAULT NULL,
  `assetSecurityFindingID` int(11) DEFAULT NULL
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

--
-- Dumping data for table `scans`
--

INSERT INTO `scans` (`scanID`, `assetID`, `initiatedBy`, `scanType`, `scanStatus`, `gvmTaskID`, `gvmReportID`, `startedAt`, `completedAt`, `findingsCount`, `findingsStored`) VALUES
(1, 3, 1, 'GVM', 'COMPLETED', '0d58ba77-95a1-4b08-bf37-0d1852e8895b', 'e3d66568-69ac-42bd-8bc3-be8b4f3a60c4', '2026-12-30 10:38:23', '2026-12-30 11:52:30', 315, 1),
(2, 1, 1, 'GVM', 'COMPLETED', 'a386954d-b460-49b2-b293-63763e85db03', '34f1c346-466a-4714-bd83-a4bdafb458a0', '2026-12-30 11:07:19', '2026-12-30 11:52:30', 157, 1),
(3, 2, 1, 'GVM', 'COMPLETED', '83a6ea6e-f5c8-4e0f-8347-fc7c76b18d86', 'fb10cb88-52b7-46a2-8b1b-c308affa312d', '2026-12-30 11:07:38', '2026-12-31 10:26:32', 91, 1);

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
-- Dumping data for table `users`
--

INSERT INTO `users` (`userID`, `roleID`, `username`, `email`, `passwordHash`, `firstName`, `lastName`, `accountStatus`, `createdAt`, `lastLogin`) VALUES
(1, 1, 'admin', 'admin@vamp.local', 'scrypt:32768:8:1$vbEMCp12KgwTXTWc$4c845a448bb883187316d63f774028ed21d0ff92e58d2008f6fbd2ca3bac41f694a297f2bc8291ce22456e399263dc53c7ca983de543ab8ead0d2c692f4479f1', 'VAMP', 'Administrator', 'Active', '2026-12-26 16:48:08', NULL);

-- --------------------------------------------------------

--
-- Table structure for table `vulnerabilities`
--

CREATE TABLE `vulnerabilities` (
  `vulnerabilityID` int(11) NOT NULL,
  `vulnerabilityName` varchar(255) NOT NULL,
  `description` text DEFAULT NULL,
  `cvssScore` float DEFAULT NULL,
  `cvssVersion` varchar(10) DEFAULT NULL,
  `severity` enum('CRITICAL','HIGH','MEDIUM','LOW') DEFAULT NULL,
  `publishedDate` date DEFAULT NULL,
  `cves` text NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;

--
-- Indexes for dumped tables
--

--
-- Indexes for table `assetinformationals`
--
ALTER TABLE `assetinformationals`
  ADD PRIMARY KEY (`assetInformationalID`),
  ADD KEY `fk_assetinformationals_assets` (`assetID`);

--
-- Indexes for table `assets`
--
ALTER TABLE `assets`
  ADD PRIMARY KEY (`assetID`);

--
-- Indexes for table `assetsecurityfindings`
--
ALTER TABLE `assetsecurityfindings`
  ADD PRIMARY KEY (`assetSecurityFindingID`),
  ADD KEY `fk_assetsecurityfindings_assets` (`assetID`);

--
-- Indexes for table `assetvulnerabilities`
--
ALTER TABLE `assetvulnerabilities`
  ADD PRIMARY KEY (`assetVulnerabilityID`),
  ADD UNIQUE KEY `uq_asset_vulnerability` (`assetID`,`vulnerabilityID`),
  ADD KEY `fk_assetvulnerabilities_vulnerabilities` (`vulnerabilityID`);

--
-- Indexes for table `roles`
--
ALTER TABLE `roles`
  ADD PRIMARY KEY (`roleID`),
  ADD UNIQUE KEY `uq_roles_roleName` (`roleName`);

--
-- Indexes for table `scanfindings`
--
ALTER TABLE `scanfindings`
  ADD PRIMARY KEY (`scanFindingID`),
  ADD KEY `fk_scanfindings_scans` (`scanID`),
  ADD KEY `fk_scanfindings_assetvulnerabilities` (`assetVulnerabilityID`),
  ADD KEY `fk_scanfindings_assetinformationals` (`assetInformationalID`),
  ADD KEY `fk_scanfindings_assetsecurityfindings` (`assetSecurityFindingID`);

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
  ADD UNIQUE KEY `uq_users_username` (`username`),
  ADD UNIQUE KEY `uq_users_email` (`email`),
  ADD KEY `fk_users_roles` (`roleID`);

--
-- Indexes for table `vulnerabilities`
--
ALTER TABLE `vulnerabilities`
  ADD PRIMARY KEY (`vulnerabilityID`);

--
-- AUTO_INCREMENT for dumped tables
--

--
-- AUTO_INCREMENT for table `assetinformationals`
--
ALTER TABLE `assetinformationals`
  MODIFY `assetInformationalID` int(11) NOT NULL AUTO_INCREMENT;

--
-- AUTO_INCREMENT for table `assets`
--
ALTER TABLE `assets`
  MODIFY `assetID` int(11) NOT NULL AUTO_INCREMENT, AUTO_INCREMENT=4;

--
-- AUTO_INCREMENT for table `assetsecurityfindings`
--
ALTER TABLE `assetsecurityfindings`
  MODIFY `assetSecurityFindingID` int(11) NOT NULL AUTO_INCREMENT;

--
-- AUTO_INCREMENT for table `assetvulnerabilities`
--
ALTER TABLE `assetvulnerabilities`
  MODIFY `assetVulnerabilityID` int(11) NOT NULL AUTO_INCREMENT;

--
-- AUTO_INCREMENT for table `roles`
--
ALTER TABLE `roles`
  MODIFY `roleID` int(11) NOT NULL AUTO_INCREMENT, AUTO_INCREMENT=2;

--
-- AUTO_INCREMENT for table `scanfindings`
--
ALTER TABLE `scanfindings`
  MODIFY `scanFindingID` int(11) NOT NULL AUTO_INCREMENT;

--
-- AUTO_INCREMENT for table `scans`
--
ALTER TABLE `scans`
  MODIFY `scanID` int(11) NOT NULL AUTO_INCREMENT, AUTO_INCREMENT=4;

--
-- AUTO_INCREMENT for table `users`
--
ALTER TABLE `users`
  MODIFY `userID` int(11) NOT NULL AUTO_INCREMENT, AUTO_INCREMENT=2;

--
-- AUTO_INCREMENT for table `vulnerabilities`
--
ALTER TABLE `vulnerabilities`
  MODIFY `vulnerabilityID` int(11) NOT NULL AUTO_INCREMENT;

--
-- Constraints for dumped tables
--

--
-- Constraints for table `assetinformationals`
--
ALTER TABLE `assetinformationals`
  ADD CONSTRAINT `fk_assetinformationals_assets` FOREIGN KEY (`assetID`) REFERENCES `assets` (`assetID`) ON DELETE CASCADE;

--
-- Constraints for table `assetsecurityfindings`
--
ALTER TABLE `assetsecurityfindings`
  ADD CONSTRAINT `fk_assetsecurityfindings_assets` FOREIGN KEY (`assetID`) REFERENCES `assets` (`assetID`) ON DELETE CASCADE;

--
-- Constraints for table `assetvulnerabilities`
--
ALTER TABLE `assetvulnerabilities`
  ADD CONSTRAINT `fk_assetvulnerabilities_assets` FOREIGN KEY (`assetID`) REFERENCES `assets` (`assetID`),
  ADD CONSTRAINT `fk_assetvulnerabilities_vulnerabilities` FOREIGN KEY (`vulnerabilityID`) REFERENCES `vulnerabilities` (`vulnerabilityID`);

--
-- Constraints for table `scanfindings`
--
ALTER TABLE `scanfindings`
  ADD CONSTRAINT `fk_scanfindings_assetinformationals` FOREIGN KEY (`assetInformationalID`) REFERENCES `assetinformationals` (`assetInformationalID`),
  ADD CONSTRAINT `fk_scanfindings_assetsecurityfindings` FOREIGN KEY (`assetSecurityFindingID`) REFERENCES `assetsecurityfindings` (`assetSecurityFindingID`),
  ADD CONSTRAINT `fk_scanfindings_assetvulnerabilities` FOREIGN KEY (`assetVulnerabilityID`) REFERENCES `assetvulnerabilities` (`assetVulnerabilityID`),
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

/*!40101 SET CHARACTER_SET_CLIENT=@OLD_CHARACTER_SET_CLIENT */;
/*!40101 SET CHARACTER_SET_RESULTS=@OLD_CHARACTER_SET_RESULTS */;
/*!40101 SET COLLATION_CONNECTION=@OLD_COLLATION_CONNECTION */;
