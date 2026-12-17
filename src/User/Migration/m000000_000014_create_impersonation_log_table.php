<?php

/*
 * This file is part of the 2amigos/yii2-usuario project.
 *
 * (c) 2amigOS! <http://2amigos.us/>
 *
 * For the full copyright and license information, please view
 * the LICENSE file that was distributed with this source code.
 */

namespace Da\User\Migration;

use Da\User\Helper\MigrationHelper;
use yii\db\Migration;

/**
 * Creates `{{%impersonation_log}}`: who acted as whom through the REST API, from when to when
 * (see \Da\User\Service\ImpersonationService).
 *
 * No foreign keys on purpose: the record must outlive both accounts.
 */
class m000000_000014_create_impersonation_log_table extends Migration
{
    /**
     * {@inheritdoc}
     */
    public function safeUp()
    {
        $this->createTable(
            '{{%impersonation_log}}',
            [
                'id' => $this->primaryKey(),
                'impersonator_id' => $this->integer()->notNull(),
                'user_id' => $this->integer()->notNull(),
                'ip' => $this->string(45),
                'user_agent' => $this->string(),
                'created_at' => $this->integer()->notNull(),
                'ended_at' => $this->integer()->null(),
            ],
            MigrationHelper::resolveTableOptions($this->db->driverName)
        );

        $this->createIndex(
            'idx_impersonation_log_impersonator_id_ended_at',
            '{{%impersonation_log}}',
            ['impersonator_id', 'ended_at']
        );
        $this->createIndex('idx_impersonation_log_user_id', '{{%impersonation_log}}', ['user_id']);
    }

    /**
     * {@inheritdoc}
     */
    public function safeDown()
    {
        $this->dropTable('{{%impersonation_log}}');
    }
}
